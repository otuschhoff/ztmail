# Changelog

Notable changes are maintained here and published as GitHub release notes.
Versions use Semantic Versioning; dates are in UTC.

## [Unreleased]

## [0.7.2] - 2026-12-18

### Added

- Add `--ldap-protection` (`gss_seal` default, or `tls`; `--ldap-ca` implies
  `tls`) in `cmd/ztmail` to configure AD LDAP transport protection.

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.65.13` to `v0.65.15` in
  both the root library module and `cmd/ztmail`.

## [0.7.1] - 2026-12-17

### Changed

- Upgrade Go directive to `1.26.12`, `github.com/otuschhoff/adbind/ad` to
  `v0.65.13` (defaulting `addns.QualificationPolicy` to
  `QualificationOptimistic` so consumers do not need an external
  `RecursionProbeZone` by default), and `github.com/otuschhoff/tblx` to
  `v0.7.0` (`cmd/ztmail`).

### Fixed

- Synchronize `TestCoalescedCanonicalMailboxLookup` to wait for all shared
  waiters to join the in-flight lookup before canceling the first waiter,
  eliminating a race-triggered CI flake.

## [0.7.0] - 2026-12-17

### Added

- Promote `internal/rfc5322` to the public stdlib-only package
  `github.com/otuschhoff/ztmail/rfc5322` for shared RFC 5322 message/envelope
  preparation and sender rewriting.
- Export `client.Reporter`, `client.OutputWriter`, `client.TrackOutput`,
  `client.CheckOutput`, `client.JoinOutput`, `client.ErrOutputFailed`, and
  `client.ErrAcceptedOutput` so external callers and the CLI can plug in custom
  diagnostic reporters without importing `internal/mail`.

### Changed

- Split the `cmd/ztmail` CLI and its rich terminal/HTML/JSON/testmail report
  renderer (`cmd/ztmail/internal/report`) into a nested Go module
  (`cmd/ztmail/go.mod`), removing `github.com/spf13/cobra`,
  `github.com/otuschhoff/tblx`, `github.com/jedib0t/go-pretty/v6`, and
  `golang.org/x/term` from the root `github.com/otuschhoff/ztmail` library
  module.
- Introduce a lightweight, zero-dependency `PlainReport` in `internal/mail` for
  `(*client.Client).Test` probes so library consumers only pull
  `github.com/otuschhoff/adbind/ad` and Go stdlib.
- Update `Makefile`, `.github/scripts/lint.sh`, `.golangci.yml`, and GitHub
  Actions workflows to build, lint, vet, fuzz, and test both the root library
  module and the nested `cmd/ztmail` module.

## [0.6.6] - 2026-12-17

### Changed

- Add ref-counted in-flight coalescing (`coalescedCanonical`) on `*client.Client`
  keyed by `(principal, realm)` so concurrent GSSAPI `Send` calls share a single
  in-flight LDAP `LookupCanonicalMailbox` RPC without cross-request staleness or
  premature cancellation when one waiter cancels.
- Reduce report-rendering heap allocations in `internal/mail/report_table.go`
  and `debug_report.go` (return `nil` from `domainSpans` on unmatched cells,
  write HTML header/cell fragments directly to `strings.Builder`, use stack
  arrays for static label/order tables), extract named date-prefix and runtime
  threshold constants, and trim redundant zero-value struct literals.

### Fixed

- Guard `reportTable.renderPlain` against short no-header rows and rows wider
  than `header`, and guard `(*adSession).Close` against nil `closeOwner` in
  `cmd/ztmail/kerberos.go`.

## [0.6.5] - 2026-12-17

### Fixed

- Add nil-receiver guards on all remaining `*mail.TestReport` methods
  (`Operation`, `Exchange`, `DNSSummary`, `DNSDiagnostic`, `Trace`,
  `Inventory`, and `Finish`, plus `err == nil` in `Finish`) and validate index
  bounds in `RecoverIssues`.

### Changed

- Fast-path `(*mail.TestReport).Measure` with a zero-allocation no-op callback
  when reporting/debug timing is disabled (eliminating ~10–12 closure and
  `time.Now()` allocations per production SMTP submission).
- Deduplicate `adtls.AssessTLSStrength` in `(*mail.TestReport).TLS` from 3× to
  1× per handshake, pre-size `summaryTable` rows, replace `sortedEndpointKeys`
  with `slices.Sorted(maps.Keys(...))`, remove the single-caller `render()`
  wrapper, and trim redundant zero-value struct literals across
  `internal/mail/`.

## [0.6.4] - 2026-12-17

### Security

- Reject empty, overlong (`> 255` bytes), whitespace, or control-character
  `EHLO`/`HELO` domains in `server/` (`501 5.5.4`), and fail closed on
  `(*server.Server).Serve(ctx, nil)`.
- Guard `Deliver` / `DeliverPrepared` against nil `context.Context` and negative
  `Timeout` values, and short-circuit `relayAttemptContext` when the remaining
  deadline budget is exhausted.

### Changed

- Pool per-session `bufio.Reader` (`32 KiB`) and `bufio.Writer` (`512 B`)
  buffers on `server.Server` via `sync.Pool`, store `*tls.ConnectionState` once
  per upgraded session, switch `closing` to `atomic.Bool`, offload `421`
  saturation rejections to bounded workers (`maxRejectWorkers = 16`) so
  `Accept()` never stalls on slow peers, and wake idle sessions immediately on
  `Serve(ctx)` cancellation via `context.AfterFunc`.
- Skip redundant per-send `PrepareAuthentication` certificate/trust cloning in
  `client.Client.Send` via `internal/mail.DeliverPrepared`, avoid `.With(...)`
  allocations in `smtpLogger` when `Logger == nil`, and remove redundant small
  wrappers (`readExternalAuthzid`, `closeRejectedRelay`).

## [0.6.3] - 2026-12-17

### Security

- Reject world-writable host `sendmail` fallback executables (`0o002`) in
  `cmd/ztmail`.
- Fail closed on invalid `IPRule.AllowedSenderDomains` entries in `server.New`
  via `dns.NormalizeHostname`.
- Guard `(*server.KeytabGSSAPIAcceptor).NewSession` against nil or zero-value
  receivers.

### Changed

- Remove the 8 one-line pass-through wrappers in `internal/mail/message.go`,
  move RFC 5322 message unit/fuzz/benchmark tests into `internal/rfc5322`, and
  call `internal/rfc5322` directly from `cmd/ztmail`.
- Inline trivial single-caller helpers across `server/`, `client/`,
  `internal/mail/`, and `cmd/ztmail/` (adopting `cmp.Or` and
  `slices.ContainsFunc`), pre-grow `bytes.Buffer` and pre-size recipient maps
  in `internal/rfc5322`, and trim redundant zero-value struct fields.

## [0.6.2] - 2026-12-14

### Added

- Add reusable client configuration and validation helpers in
  `github.com/otuschhoff/ztmail/client`: `DefaultRelay`, `DefaultSPN`,
  `Target`, `ResolveTarget`, `ValidateSenderAddress`, `NormalizeRecipients`,
  `TLSFiles`, `ValidateTLSFiles`, `LoadAuthConfig`, `DNSOnlyCredentials`, and
  `NewDNSOnlyAD`.

### Security

- Harden `github.com/otuschhoff/ztmail/server` against SMTP protocol abuse and
  slowloris/smuggling edge cases:
  - Enforce `SessionTimeout` on every read, write, and TLS handshake deadline
    (including mid-`DATA` and `AUTH` reads).
  - Reject plaintext pipelining buffered before `STARTTLS` (`501 5.5.4`),
    enforce strict CRLF `.\r\n` `DATA` termination (ignoring bare `.\n`), cap
    `DATA` line length (`64 KiB` → `500 5.2.3`), and immediately reject
    oversized `DATA` streams (`552 5.3.4`).
  - Enforce RFC 4954 / RFC 5321 state transitions: reject nested `MAIL`
    without `RSET`, mid-transaction `AUTH`, and re-`AUTH` on already
    authenticated sessions (`503 5.5.1`), and clear pending mTLS state on
    successful GSSAPI authentication.
  - Validate trailing ESMTP parameters on `MAIL FROM:` (`SIZE=` checked early
    against `MaxMessageBytes` and `BODY=7BIT|8BITMIME`) and reject malformed or
    unrecognized trailing tokens on `MAIL FROM:` / `RCPT TO:` (`501 5.5.4`).
  - Fail closed on empty or whitespace-only entries in
    `GSSAPIConfig.AllowedRealms` and `AllowedPrincipals`, and guard
    `(*Server).Shutdown(nil)`.

### Changed

- Add structured `slog` operational logging to `server/` for connection
  saturation, authentication failures, and message delivery outcomes (never
  logging tokens, secrets, or message bodies), and reduce per-session heap
  allocations by reusing `bufio.Reader` / `bufio.Writer` across `STARTTLS` and
  avoiding unnecessary `DATA` recipient/response copies.
- Delegate CLI target resolution, sender/recipient normalization, and TLS
  file validation/loading in `cmd/ztmail` to `client/` helpers and remove
  redundant low-value wrapper functions.

## [0.6.1] - 2026-12-14

### Added

- Add `server.NewKeytabGSSAPIAcceptor` (`server.KeytabGSSAPIAcceptor`) backed by
  `adbind/ad/kerberos.NewAcceptor` for turnkey private-keytab `SMTP AUTH GSSAPI`
  verification in `github.com/otuschhoff/ztmail/server`.

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.30.3` to `v0.30.4` and
  adopt new upstream server mTLS, GSSAPI, telemetry, and CLI helpers (~126 net
  lines removed):
  - Replace local mTLS chain verification, CA allow/deny selector matching,
    client principal extraction, and server TLS config building in `server/`
    with `(*adtls.PreparedTrust).VerifyClient`, `adtls.ExtractClientPrincipal`
    (adding AD UPN/PKINIT SAN support), and `adtls.ServerTLSConfig`.
  - Replace local `cloneInventoryEvent`/`cloneInventoryEndpoints` with
    `(discovery.InventoryEvent).Clone()`, `tlsCertificateValidity` deduplication
    and `verifiedChainBits` with `adtls.ChainCertificates` and
    `TLSStrengthAssessment.VerifiedChainBits`, and `hasSSPIContext`/ticket
    strength math with `(kerberos.TicketMetadata).HasSSPIContext()` and
    `(kerberos.TicketMetadata).AssessStrength()`.
  - Delegate realm/SPN validation in `client/` and `cmd/ztmail` to
    `kerberos.ValidateRealm`/`kerberos.ValidateSPN`, and CLI logger setup in
    `cmd/ztmail/logging.go` to `adcli.NewLogger`.

## [0.6.0] - 2026-12-13

### Added

- Add public SMTP submission client package `github.com/otuschhoff/ztmail/client`
  (`Client`, `Options`, `Message`, `Result`, `New`, `Send`, `Test`, `Deliver`,
  `Config`, `Resolver`, `Backend`, `SecurityContext`, `ADBackend`,
  `PrepareAuthentication`, `ParseCASelector`) while preserving root `ztmail`
  re-exports for backwards compatibility.
- Add public fail-closed SMTP receiving/submission server package
  `github.com/otuschhoff/ztmail/server`:
  - `Server`, `Config`, `TLSMode` (`TLSRequired`, `TLSImplicit`, `TLSOptional`),
    `New`, `ListenAndServe`, `Serve`, and graceful `Shutdown(ctx)` with bounded
    `MaxConnections`, `MaxMessageBytes`, `MaxRecipients`, and per-stage
    read/write/session timeouts.
  - Composable `AuthPolicy` supporting mTLS and mTLS + `SMTP AUTH EXTERNAL`
    (with `adbind/ad/adtls.PreparedTrust`, client CA allow/deny SHA-256
    selectors, and leaf/EKU checks), server-side `SMTP AUTH GSSAPI`
    (`GSSAPIAcceptor` / `GSSAPISession` with realm/principal allowlists and
    TLS-required default), and explicit peer IP/CIDR allowlist rules
    (`IPRule` with optional `RequireTLS` and `AllowedSenderDomains`), plus
    `AuthorizeSender` / `AuthorizeRecipient` hooks.
  - Full RFC 5321 SMTP session state machine (`EHLO`/`HELO`, `STARTTLS`,
    `AUTH EXTERNAL`, `AUTH GSSAPI`, `MAIL`, `RCPT`, `DATA` with dot-unstuffing,
    `RSET`, `NOOP`, `QUIT`) and end-to-end `client/` ↔ `server/` integration
    tests.
- Extract shared RFC 5322 message validation, blind-recipient stripping, sender
  rewriting, and envelope address normalization into `internal/rfc5322` for
  shared use across `client/`, `server/`, `cmd/ztmail`, and `internal/mail`.

### Changed

- Rewire `cmd/ztmail` to consume `github.com/otuschhoff/ztmail/client` and
  `internal/rfc5322` directly instead of calling low-level `internal/mail`
  delivery and message APIs.

## [0.5.5] - 2026-12-13

### Changed

- Upgrade `github.com/otuschhoff/tblx` from `v0.4.0` to `v0.5.1` and migrate
  diagnostic report cell styling to purely descriptive `tblx.Cell`,
  `tblx.Span`, `tblx.Tone`, `Bold`, and `tblx.CLIColumnHints.SoftWrap`:
  - Replace all production ANSI escape formatting and manual ANSI-aware
    soft-wrapping in `internal/mail/report_table.go` with renderer-neutral
    `describeReportCell`, `describeSpecialReportCell`,
    `describeCredentialSourceCell`, `reportCellTone`, `domainCell`, and
    `domainSpans`.
  - Pass `tblx.Cell` values directly to `tblx/cli.Render` (delegating all
    terminal ANSI styling and word-boundary soft wrapping to `tblx`) and render
    the same descriptive cells to inline email-safe HTML via `renderHTMLCell`.

## [0.5.4] - 2026-12-12

### Changed

- Migrate diagnostic report table rendering and ANSI cell styling from direct
  `github.com/jedib0t/go-pretty/v6` imports to `github.com/otuschhoff/tblx`
  `v0.4.0`:
  - Replace `table.NewWriter()` rendering and `go-pretty/v6/text` color helpers
    in `internal/mail/report_table.go` with `tblx.Table`, `tblx.Row`,
    `tblx.Column`, `tblx/cli.Render`, and `tblx` SGR constants/helpers.
  - Add ANSI-aware word-boundary soft wrapping (`softWrapText`) that preserves
    active SGR styling across wrapped continuation lines with a zero-allocation
    fast path for non-wrapping cells.
  - Migrate all report builders, test fixtures, and `docs/diagnostics.md` away
    from direct `go-pretty` usage and remove `github.com/jedib0t/go-pretty/v6`
    from direct dependencies in `go.mod`.

## [0.5.3] - 2026-12-12

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.30.1` to `v0.30.3` and
  adopt the new `ad/adcli`, `ad/adclient`, `ad/adtls`, `ad/kerberos`, and
  `ad/kerberos/keytab` helpers (~220 net lines removed):
  - Replace local password-prompt orchestration (`passwordPromptRequest`,
    `promptPrincipal`, `readPasswordCredentials`) with
    `adcli.PromptPasswordCredentials`, forwarding structured `Logger` and
    `Observe` hooks and gating `OnPasswordPrompt` on non-nil reports.
  - Remove the local leaf-hook workaround in `adOptionsForCredentials` (now
    handled directly by `adcli.ClientConfig.Build`), delegate `diagnoseDNS` to
    `(*adclient.Client).DiagnoseDNS`, `stopCredentialFallback` to
    `adcli.IsFatalFallbackError`, `reportCredentialSource` to
    `(kerberos.Options).SourcePath`, and keytab inspection in `openADSource` to
    `keytab.InspectAccountPrincipals`.
  - Type-alias `mail.CASelectorKind`, `mail.CASelector`, `mail.ServerTrust`,
    `mail.CertificateInfo`, and `mail.ServerVerificationInfo` directly to
    `adtls.*`, replace local `preparedServerTrust`/`preparedTrustMatches` and
    conversion glue with `*adtls.PreparedTrust` and `(*adtls.PreparedTrust).Matches`,
    avoid per-dial CA/selector cloning on cached trust hits, and retire
    `mail.ParseCASelectorLists` and `certificateInfo`.

## [0.5.2] - 2026-12-11

### Changed

- Retire leftover single-line `adbind/ad` migration wrappers across
  `internal/mail`, `cmd/ztmail`, and the root `ztmail` package:
  - Rename `mail.Resolver.Resolve` and `(*mail.ADBackend).Resolve` to
    `LookupHost` so `*adclient.Client` satisfies `mail.Resolver` directly,
    retiring `mail.ADResolver` and `adDNSOwner`.
  - Remove `mail.DNSName` (`internal/mail/names.go` and
    `internal/mail/names_test.go`); call `dns.NormalizeHostname` directly.
  - Remove `mail.CanonicalMailbox`, `mail.CanonicalMail`, and
    `mail.LookupCanonicalMail`; call `(*adclient.Client).LookupCanonicalMailbox`
    and `directory.CanonicalMailbox` directly.
  - Remove `mail.validateClientCertificate`, `mail.LoadClientCertificate`, and
    `mail.LoadServerCAs`; call `adtls.LoadClientCertificate` and
    `adtls.LoadCABundle` directly.

## [0.5.1] - 2026-12-11

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.29.2` to `v0.30.1` and
  adopt the new Tier 1 SDK helpers and `ad/adcli` leaf package (~269 net lines
  removed):
  - Delegate `mail.DNSName` to `dns.NormalizeHostname`, `mail.CanonicalMail`
    to `directory.LookupCanonicalMailbox`, `mail.LookupCanonicalMail` to
    `(*adclient.Client).LookupCanonicalMailbox`, and `(*mail.ADBackend).Resolve`
    to `(*adclient.Client).LookupHost`.
  - Delegate CLI credential building, fallback attempt ordering, composed
    `adclient.ADOptions` construction, and DNS failure summaries to
    `adcli.CredentialConfig`, `adcli.ClientConfig`, and
    `adcli.SummarizeDNSFailure`, retiring local `adDNSFailure`,
    `configurePKINITCredentials`, `resolveCCacheFlag`, `applyADReportHooks`,
    `credentialSources`, and `credentialAttempt`.
  - Delegate password prompt username and principal normalization to
    `prompt.NormalizeUsername` and `keytab.NormalizePrincipal`.
  - Delegate CA selector list parsing to `adtls.ParseCASelectorLists` via
    `mail.ParseCASelectorLists`, simplify `parseDNSServers` to
    `validateDNSServers`, and split `mail.PrepareAuthentication` validation
    helpers.

## [0.5.0] - 2026-12-11

### Added

- Add Kerberos PKINIT (`--cred-source pkinit`, `--pkinit-cert`, `--pkinit-key`,
  `--pkinit-ca`) backed by `github.com/otuschhoff/adbind/ad` `v0.29.2`
  (`kerberos.SourcePKINIT` and `adtls.PrepareTrust`) to acquire a Kerberos TGT
  from an X.509 client certificate and private key for `SMTP AUTH GSSAPI` and
  canonical AD mailbox lookup, including `--cred-source auto` selection,
  `--password-prompt` fallback ordering, mTLS conflict guards, and diagnostic
  credential-source path reporting.
- Document PKINIT usage and fallback order in `docs/advanced-usage.md`.

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.29.1` to `v0.29.2`.
- Replace retained full DER certificate copies in `preparedServerTrust` with
  SHA-256 digests (`[][32]byte`) to reduce memory overhead on large CA bundles.
- Split CLI flag registration (`registerCommandFlags`) into grouped helpers,
  inline 1-line `adtls.*` strength pass-through wrappers in
  `internal/mail/tls_report.go`, deduplicate `fileBackedCredentialSource`, and
  update stale version references in `docs/build.md`.

### Security

- Bound `readDefaultSender` (`default-from.txt`) reads to 4 KiB via
  `io.LimitReader` with explicit close-error joining.

## [0.4.3] - 2026-12-11

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.23.1` to `v0.29.1` and
  adopt `ad/adtls` and `ad/adtest` StartTLS across TLS credential loading,
  server trust-policy verification, handshake evidence, NIST SP 800-57
  strength assessment, and LDAP race tests (~820 net lines removed):
  - Delegate client-certificate loading, cloning, and validation to
    `adtls.LoadClientCertificate`, `adtls.CloneClientCertificate`, and
    `adtls.ValidateClientCertificate`, retiring `internal/mail/tls_key_unix.go`
    and `internal/mail/tls_key_windows.go`.
  - Delegate strict CA PEM bundle loading to `adtls.LoadCABundle` and retire
    local `decodeServerCA`.
  - Back `preparedServerTrust` and handshake verification with
    `adtls.PrepareTrust`, `(*adtls.PreparedTrust).VerifyPeer`,
    `adtls.TLSConfig` (`OnVerified`), `adtls.DescribeCertificate`, and
    `adtls.ParseCASelector` / `(adtls.CASelector).Matches`.
  - Delegate NIST SP 800-57 TLS strength estimation in
    `internal/mail/tls_report.go` to `adtls.PublicKeyStrength`,
    `adtls.SignatureStrength`, `adtls.KeyExchangeStrength`,
    `adtls.CipherStrength`, and `adtls.AssessTLSStrength`.
  - Use `adtest.Options{StartTLS: true}` in `internal/mail/ldap_race_test.go`
    and retire the local BER StartTLS test bridge.
  - Handle `kerberos.SourcePKINIT` in CLI credential-source reporting.

### Fixed

- Accept empty `hostinfo.PlatformDomain()` without error in macOS native smoke
  checks (`cmd/ztmail/host_native_test.go`).

## [0.4.2] - 2026-12-10

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.21.1` to `v0.23.1` and
  adopt `ad/hostinfo` (`DiscoverHost`, `PlatformHostname`, `PlatformDomain`,
  `ErrHostDomainUnavailable`) for cross-platform host FQDN and AD DNS domain
  discovery across Linux, macOS, and Windows.
- Retire local host/domain discovery files (`cmd/ztmail/discovery.go`,
  `cmd/ztmail/host_unix.go`, `cmd/ztmail/host_windows.go`,
  `cmd/ztmail/host_unix_test.go`).
- Normalize explicit relative `--ccache` CLI flag values before delegating to
  `kerberos.ResolveFileCCache` (matching `ad/v0.22.0+` strict relative-path
  rejection for environment and `krb5.conf` caches).
- Replace per-call RSA/ECDSA lookup literals in `internal/mail/tls_report.go`
  with named NIST SP 800-57 strength constants and zero-allocation switches,
  add a string fast-path in `jsonReportTableFrom`, and simplify high-complexity
  helpers across `cmd/ztmail` and `internal/mail`.
- Update `docs/implementation.md` to reflect current AD SDK ownership.

### Security

- Enforce bounded file-read limits on `LoadClientCertificate` (1 MiB) and
  `LoadServerCAs` (8 MiB), zeroing oversized buffers before returning an error.

### Fixed

- Make JSON table/snapshot error tests in `internal/mail/report_json_test.go`
  compatible with both Go 1.26 and Go 1.27 `encoding/json` behavior.

## [0.4.1] - 2026-12-10

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.19.4` to `v0.21.1` and
  adopt `ad/kerberos/prompt` (`OpenTerminal`, `PasswordWithTerminal`,
  `PasswordRequest`) for cross-platform controlling-terminal Kerberos password
  prompting across Linux, macOS, and Windows.
- Retire local platform terminal adapters (`cmd/ztmail/password_unix.go`,
  `cmd/ztmail/password_windows.go`) and duplicate interactive prompt/line-read
  helpers in `cmd/ztmail/password.go`.

## [0.4.0] - 2026-12-10

### Added

- Add opt-in structured operational logging on `log/slog` via `--log-level`
  (`off|debug|info|warn|error`, default `off`), `--log-format` (`text|json`,
  default `text`), and library `Options.Logger`, forwarding through the AD
  SDK's `observe.Hooks.Logger` without logging message bodies or credentials.

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` from `v0.8.3` to `v0.19.4` and
  retire duplicated local AD, Kerberos, and directory helpers:
  - Delegate RFC 5321/5322 quoted local-part mailbox handling directly to
    `directory.CanonicalMail` (preserving stored spelling) and replace
    `directoryComputer` with `directory.HasObjectClass` and
    `schema.AttrObjectClass`.
  - Replace manual single-use LDAP racing cleanup with
    `(*adclient.Client).WithSingleUseRace`.
  - Replace direct `gokrb5` flag and enctype usage with
    `kerberos.InitMutualSecContext` and `(kerberos.EnctypeMetadata).Strength()`.
  - Replace local `FILE:` ccache path resolution, keytab account-principal
    filtering, and DNS bootstrap parsing with `kerberos.ResolveFileCCache`,
    `keytab.AccountPrincipals`, and `addns.ParseBootstrap`.
  - Migrate directory and LDAP race tests to `directory.Querier`
    (`FindUniqueQuery` / `RootDSEQuery`) and `ad/adtest`, removing direct
    `github.com/otuschhoff/gokrb5/v8`, `github.com/go-ldap/ldap/v3`, and
    `github.com/go-asn1-ber/asn1-ber` dependencies from `go.mod`.
- Adopt a pinned 23-analyzer lint suite (`sloglint` included) and complete
  codebase complexity, naming, initialization, and test-fixture cleanups.

### Fixed

- Close each SMTP transport once across cancellation, protocol shutdown and
  deferred cleanup, retaining independent close errors alongside the original
  failure. Keep confirmed DATA accepted with a cleanup warning unless required
  warning output fails; preserve cancellation and uncertain-delivery causes
  without retrying a submission.
- Preserve resolver-configuration close errors on Linux/macOS, including an
  independent scanner error, rather than returning a successfully read suffix.

## [0.3.2] - 2026-11-14

Prepared patch version; no `v0.3.2` tag or GitHub Release has been published.

### Fixed

- Start later admitted relay addresses promptly after a stalled TCP candidate:
  cap nonfinal attempts at 750 ms or their smaller remaining-budget share,
  retaining the final/single candidate's operation deadline. Keep attempts
  sequential, preserve cancellation and independent TCP/output/close failures,
  and close connections rejected by required-output failure without SMTP replay.
- Preserve required quoting and escaping in supported SMTP mailbox local-parts
  across explicit/header recipients, sender rewriting, canonical AD mail,
  saved senders and native sendmail arguments. Normalize unnecessary quoting
  consistently without changing null-envelope, alias or blind-recipient policy.
- Reject non-ASCII, whitespace and control bytes in header field names before
  copying or classifying them, including disguised Bcc/Resent-Bcc fields.
- Preserve cancellation/deadline identity and original SMTP I/O causes at
  failed protocol stages. Keep unconfirmed DATA uncertain and confirmed DATA
  accepted despite cancellation during QUIT or cleanup; do not reclassify
  unrelated protocol/security errors as cancellation.
- Reject typed-nil certificate signers before invoking their methods, including
  custom signers and nil Ed25519 keys, without restricting valid custom signers.
- Reject every malformed CA PEM entry rather than skipping invalid blocks
  before or between valid certificates; retain valid LF/CRLF bundles and
  whitespace-separated certificates.
- Attribute EXTERNAL authentication to SMTP authentication time and retain
  completed DC response evidence across changing advertised/current/retired
  addresses. Own retained inventory slices independently of SDK callbacks.
- Allow report writers to update report state or enqueue finite recursive
  lines without deadlocking. Preserve ordered synchronous output, short-write
  failures and independent operational errors without holding the state lock
  during arbitrary writer calls.
- Stop credential/submission stages after an observed required-output failure.
  Preserve confirmed DATA/native exit-zero acceptance with an explicit
  "accepted; do not retry" error if local status/warning output fails, rather
  than replaying, falling back or calling output-only failure uncertain DATA.
  Detect short writes in credential prompts and clear passwords when trailing
  prompt output fails.
- Reject invalid numeric DNS bootstrap endpoints before host discovery,
  message input or credential work, including AD-default-sender lookup and
  certificate modes. Local-only saved-sender actions still ignore unused AD
  DNS settings.

### Changed

- Add message/mailbox/HTML/schema fuzz seeds to ordinary tests and separate
  bounded campaigns; enforce non-mutating formatting and shuffled race tests.
  Validate offline Windows amd64/macOS arm64 native host/config/console/TLS
  smoke CI, including a verified detached Windows console-error path.
  Native validation and live pilots remain separate from cross-compilation.
- Document unrestricted input lengths and caller-side byte/concurrency
  admission instead of introducing new message/header/recipient limits.
- Reduce message-preparation copying and folded-header accumulation costs,
  preserving input ownership, body bytes, envelope rules and blind-recipient
  stripping.
- Use an endpoint sweep for diagnostic runtime attribution and render-local
  domain formatting. Render owned report snapshots outside the observation
  lock and reuse tables/MIME buffers without changing JSON v2 or decoded output.
  Required-output failures during rendering still abort before the envelope.
- Reuse independently owned custom-CA parsing and replacement-root preparation
  across repeated operations. Keep system-root loading, signer/key matching,
  time/hostname/path verification, policy decisions and authentication evidence
  operation-local.
- Clarify warning categories, GSSAPI-only credential ownership, operation
  deadlines, blocking callback limitations and awaited detached cleanup
  allowances. Concise reports still emit at finalization.
- Document non-destructive rollback to the immutable previous release without
  message replay, and distinguish prepared source versions from published tags.

### Compatibility and limitations

- Public options/APIs, JSON v2, body/input ownership, saved-sender paths,
  authentication isolation and no-automatic-replay behavior remain unchanged.
  Header field names now strictly reject invalid RFC syntax; valid quoted
  mailbox local-parts retain required SMTP envelope quoting.
- Required-output failures can now return explicit errors even with confirmed
  acceptance. Inspect acceptance independently; do not automatically retry an
  accepted or uncertain message.
- Message/header/recipient lengths remain unrestricted. Deadlines do not
  preempt arbitrary synchronous I/O/signers or guarantee total wall-clock/RAM
  bounds; owned LDAP cleanup has a separate five-second allowance.
- Native Windows/macOS system/append-root expiry grace remains unsupported;
  replacement roots are supported. macOS binaries are not signed/notarized.
  Offline/native CI does not certify interactive password echo/cancellation,
  domain-joined SSPI, live AD/LDAP/KDC/SMTP, or production throughput/capacity.

## [0.3.1] - 2026-11-09

### Fixed

- Upgrade the AD SDK to `v0.8.3` and use its default liberal, IPv4-first host
  resolver. Keep working IPv4/A results when IPv6/AAAA replies are malformed,
  unavailable or otherwise fail, including empty negative replies without SOA
  evidence from corporate resolvers. Preserve failed-family diagnostic metadata,
  IPv6-only support, cancellation, namespace checks and qualification proofs.
- Summarize AD DNS failures with the query type, server, cause and resolver
  guidance instead of repeating the full nested credential/Kerberos error
  chain. Retain all underlying error causes and expose the full chain with
  `--verbose`; keep cancellation and cleanup failures explicit.
- Label failed password sign-ins accurately rather than unconditionally
  reporting a configuration or post-acquisition failure. Preserve the existing
  prohibition on native sendmail fallback after a failed password sign-in.

### Changed

- Add regression coverage for liberal DNS policies across all lookup purposes,
  working IPv4 results with malformed, SERVFAIL, NODATA or NXDOMAIN AAAA
  responses, retained diagnostics, error summaries and password fallback safety.
- Document liberal host resolution, DNS failure troubleshooting and the SDK's
  internal Kerberos routing marker.

## [0.3.0] - 2026-11-03

### Added

- Explicit certificate-only `--auth mtls` and certificate-backed SMTP
  `--auth mtls-external`, with CLI PEM loading and typed library configuration,
  credential-independent SDK DNS, operation-local certificate evidence and
  fail-closed authentication. GSSAPI remains the default; certificate modes
  never acquire Kerberos/SSPI/password credentials, query LDAP or use native
  sendmail fallback.
- SMTP system/append/replace server-root policies, certificate/SPKI SHA-256
  anchor allow and chain-CA deny selectors, bounded server-leaf expiry grace
  and a separately scoped unverifiable-issuer exception. Preserve all
  non-exempt checks and disclose configured/used exceptions. Native
  Windows/macOS system-root expiry grace is explicitly unsupported; replacement
  roots are supported.
- Method-aware certificate identity/validity/crypto diagnostics and testmail
  JSON schema v2, with separate TLS/presentation/SMTP evidence, explicit
  not-applicable Kerberos fields and a method-neutral pre-DATA snapshot.

### Changed

- Require configured sender and explicit/header recipients for certificate
  submissions; testmail additionally requires a non-null sender and explicit
  recipients. Preserve message privacy, null envelopes, DATA uncertainty and
  post-acceptance warnings without retries. Document relay prerequisites,
  trust risks, schema migration and unperformed operator-only checks.
- Migrate all testmail JSON attachments, including GSSAPI reports, from
  schema v1 to v2. Consumers must accept the new
  `after_transport_authentication_before_data` snapshot phase and structured
  authentication evidence; existing applicable table IDs/columns are retained
  and debug reports add an `authentication` table.
- Surface configured and actually used server-TLS exceptions and certificate-only
  authorization limitations through library `Result.Warnings` as well as local
  reports. Warnings are separate from `Result.Accepted` and never imply delivery
  acceptance. Preserve UTC validity formatting and raw JSON values.

### Known limitations

- Combined mTLS-GSSAPI is not implemented. EXTERNAL needs explicit relay support
  and certificate mapping; certificate-only TLS does not independently confirm
  relay-side client verification or authorization.
- Native Windows/macOS runtime and production AD/relay pilots remain operator
  checks, not inferred from cross-builds. The real-CLI isolated DNS-port-53
  integration test is explicitly skipped when binding is denied; deterministic
  SDK DNS, CLI validation, shared transport and public library tests remain
  required.

## [0.2.17] - 2026-11-03

### Changed

- Format validity-table UTC start/end as `YYYY-MM-DD` when more than 48 hours
  from the report snapshot, otherwise as `YYYY-MM-DD hh:mm`. Grey matching UTC
  year/month/day prefixes in HTML and colour-enabled terminal reports,
  retaining normal time colour and shared unstyled plain-text/JSON values.
- Display Age as grey `new` and Start as `now` for valid, non-future starts
  strictly less than five seconds old. Apply the same snapshot-based policy to
  TLS certificates, Kerberos SMTP tickets and SSPI contexts, keeping future
  starts, unavailable/invalid timestamps, provenance and remaining validity
  explicit and retaining raw `now`/`new` in plain-text and JSON reports.

## [0.2.16] - 2026-11-03

### Fixed

- Do not reject authenticated host/computer principals solely because their
  matched AD object has no mailbox. Attempt canonical lookup, classify hosts
  using complete LDAP `objectClass` metadata, and report missing host mail as a
  warning in CLI/library diagnostics. Keep user mailbox requirements, missing
  objects, malformed/ambiguous/incomplete data and LDAP/cleanup failures strict.
- For mailbox-less host testmail, require a non-null configured sender and use
  it as the recipient only when no explicit recipient was supplied. Preserve
  canonical recipients for hosts with mail, normal user behavior and strict
  normal-submission/library recipient requirements. Clarify lookup and
  AD-default-sender errors instead of suggesting that `-f` supplies AD mail.

### Changed

- Restrict CLI keytab auto-selection to single-component user and machine-account
  principals in the selected realm. Ignore all service-form/SPN entries,
  including `host/fqdn`, while retaining explicit `--principal` overrides,
  entry order and deduplication.
- Show debug DC rows only when a complete protocol reply supplies a response
  latency. Omit connection-only, unanswered-failure and canceled-only rows in
  terminal, testmail and JSON; keep measured zero latency and protocol-error
  replies, without substituting connection/failed-attempt timing.

## [0.2.15] - 2026-11-03

### Added

- Enable complete single-use canonical LDAP read racing across up to eight
  discovered/admitted DCs by default in the CLI. Add
  `--ldap-race-candidates` (1-8) and `--no-ldap-race`; expose opt-in
  `Options.LDAPRaceCandidates` (0-8) in the Go library without changing its
  ordinary-read default or borrowed AD ownership.
- Keep verified RootDSE and scoped user search on the same candidate DC.
  Elect the first complete result, including absent/ambiguous outcomes;
  cancel/drain losers and explicitly surface racing-view cleanup failures.
  Apply the shared lookup to sending, diagnostics and AD-based saved-sender
  management, retaining sender-override skip behavior.

### Changed

- Render technical names and values in HTML testmail with monospace fonts while
  retaining status and domain colours. Highlight the password credential source
  in yellow in HTML and colour-enabled terminal test/testmail tables; keep plain
  text and JSON unstyled.
- Upgrade `github.com/otuschhoff/adbind/ad` to `v0.8.1`. Use
  `directory.UserByPrincipal` and SDK `FindUnique` instead of local LDAP
  identity filters. Preserve UPN/SAM/SPN matching and escaping while adopting
  stricter SDK identity and entry-DN validation.
- Attribute complete ordinary/raced LDAP operation scopes to LDAP runtime
  without treating scope events as extra endpoint wire attempts.
- Reorganize the README around objective, use cases, typical usage and advanced
  usage. Move detailed operational, diagnostic, library, implementation and
  build/release documentation into linked topic guides.

## [0.2.14] - 2026-11-03

### Added

- Add per-user plaintext default-sender configuration with
  `--set-default-from`, `--set-default-from-ad`, `--show-default-from` and
  `--unset-default-from`. Explicit `-f` wins over the saved default, which wins
  over canonical AD mail. AD setting permits password prompting only for that
  management action and needs LDAP tickets, not a reachable SMTP gateway.
- Enable Linux CLI fallback to the host's sendmail for unavailable credentials,
  undiscoverable host AD domain and relay DNS/TCP failures, with
  `--no-sendmail-fallback` and `--sendmail-path` controls. Preserve original
  sender headers when no configured/authenticated sender exists, retain
  explicit null envelopes, and allow simple local recipient aliases when the
  host domain is unknown.
- Prevent recursive native invocation and unsafe file/pipe/include recipients.
  Never fall back after SMTP/TLS/auth rejection, uncertain submission,
  cancellation, fatal credential lifecycle errors or AD post-acquisition
  failure. Keep diagnostics and the library strict; preserve primary errors
  and flag native failures after startup as uncertain.

## [0.2.13] - 2026-11-03

### Added

- Always attach `ztmail-report.json` to testmail using multipart/mixed around
  the existing text/HTML alternatives. Export a versioned schema with stable
  table IDs, unstyled columns/rows, notes and one shared pre-DATA snapshot time.
  Follow debug/verbose table selection and exclude final delivery/cleanup.
- Add separate debug TLS certificate/connection, TLS/Kerberos cryptography,
  and validity tables. Show the actual SMTP authentication ticket's encryption
  and session-key enctypes, nominal key sizes, supported AES key-strength
  estimates, and weakest-component totals rather than sums.
- Show UTC start/end, relative age/remaining validity and effective-start
  provenance for unique TLS certificates and the SMTP ticket. Keep unavailable
  metadata explicit, legacy/unknown algorithms unrated, and SSPI context
  crypto/lifetime separate from OS-managed ticket metadata. Include the
  `crypto` and `validity` tables and limitations in JSON attachments.
- Add Execution runtime directly after Total runtime when a password was
  actually prompted. Exclude the principal/password prompt interval while
  preserving total wall time, including without debug and in testmail JSON.

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` to v0.7.0 and consume safe metadata
  from the actual SMTP GSSAPI context after authentication, without additional
  credential reads, ticket acquisition or network/native queries.
- Move User directly below AD domain and Authentication method below Cred
  source in test reports. Include resolved keytab or FILE-cache paths,
  including default/environment cache paths, in grey beside the source.
- Separate SMTP QUIT and measured security-context, connection, and credential
  cleanup from Other / untracked. Add host/domain discovery, local user lookup,
  credential prompting, report preparation/output and AD setup/orchestration
  categories; count overlapping work once. Show credential prompting first
  when applicable, followed by AD setup/orchestration, and classify preliminary
  keytab inspection/principal selection under Kerberos.
- Omit entire runtime breakdown rows below 0.1 ms using unrounded durations.
  Values at or above the threshold remain visible.
- Right-align mainly numerical columns, including bit strengths and relative
  durations, in terminal and HTML tables. Keep NIST strength, Age and Remaining
  right-aligned even when values are unavailable or status-bearing.

## [0.2.12] - 2026-11-02

### Changed

- Upgrade `github.com/otuschhoff/adbind/ad` to v0.5.1, enabling bounded,
  TTL-aware discovery and shared DC address caching on the CLI's NewAD path.
  Preserve actual-wire diagnostic counts and cache-free direct relay DNS
  lookups; borrowed library clients retain their owner's discovery policy.
- Simplify password-fallback wording and omit resolved earlier credential
  failures from concise reports after successful password sign-in. Keep full
  details with `--verbose` and preserve causes when fallback ultimately fails.
- Omit untested and canceled-only DC service rows, removing non-applicable
  LDAP/Kerberos port combinations. Shorten response status to `Responded`
  without authentication disclaimers in the DC table.
- Standardize displayed response times and runtimes to one decimal place,
  using milliseconds below one second and seconds otherwise across reports
  and verbose diagnostic output.

### Fixed

- Allow Ctrl+C to terminate the CLI while blocked waiting for message stdin,
  including interactive startup without arguments and open pipes. Cancel
  before credential acquisition or SMTP submission; preserve message parsing,
  dot termination and input-error reporting.

## [0.2.11] - 2026-11-02

### Changed

- Move TLS version and strength to the end of transport-security details and
  report a conservative NIST-equivalent classical strength estimate, limited
  by observable cipher, key exchange and verified certificate-chain metadata.
  Use compact `~112bit` strength and `+69 days` remaining-validity notation.
  Show unavailable estimates and document unobservable handshake signatures.
- Add a debug TLS certificate/connection table with certificate key type,
  equivalent strength, identity/validity, key exchange and full cipher suite.
- Right-align numeric/duration columns in terminal and HTML reports, keeping
  missing-value dashes aligned; sort DC rows by hostname, protocol and port.

## [0.2.10] - 2026-11-02

### Changed

- Hide per-DC Kerberos rows for SSPI, include observed per-DC DNS reply latency
  when resolver endpoints can be matched, and display missing response metrics
  as grey dashes. Add compact negotiated TLS version and cipher/key-size labels.
- Rename `--auth` to `--cred-source` for selecting auto, keytab, ccache or SSPI
  credentials. The default and credential-selection behavior are unchanged;
  update existing invocations because `--auth` is no longer accepted.

## [0.2.9] - 2026-11-02

### Changed

- Move Mail (from) above User in test reports, show the authentication method
  (currently GSSAPI), and include User, Cred source and SPN only for GSSAPI.
  Prefix the verified TLS certificate CN with `CN=` and show its remaining
  lifetime in short human-readable form across CLI and testmail reports.
- Match testmail HTML styling to the CLI with bold green success markers,
  grey AD-domain suffixes and coloured status labels. Add grey table borders
  and rounded HTML corners where supported by the email client.
- Render colour-enabled CLI table borders in grey and successful `OK` markers
  in bold. Keep plain-text email and non-colour terminal reports unstyled.

## [0.2.8] - 2026-11-02

### Changed

- Format diagnostic testmail as multipart/alternative with styled HTML tables
  and a border-free `Key: Value` plain-text fallback, including debug details.
  Keep terminal tables unchanged and escape all report values in HTML.

## [0.2.7] - 2026-11-02

### Added

- Add `--testmail` to run diagnostic checks and send an uncoloured UTF-8 report
  after SMTP authentication, without reading stdin. Default to the authenticated
  user's canonical AD address, or accept explicit recipients. Support sender
  overrides and `--debug` inventory/runtime detail.
- Report actual testmail relay acceptance locally and clearly distinguish the
  emailed pre-DATA snapshot from later delivery/QUIT/cleanup results. Preserve
  no-email `--test`, failure-before-send and uncertain-delivery semantics.

## [0.2.6] - 2026-11-02

### Changed

- When recipients are omitted, read header recipients automatically, then
  fall back to the authenticated user's canonical AD mail. Apply the same
  behavior to CLI and library, including with sender overrides/null senders.
- Remove redundant test-table column headers, shorten authentication success
  to `OK`, and show healthy TLS as `OK (certificate CN)`. On interactive colour
  output, grey AD-domain suffixes in names/addresses and colour only the success
  marker green. Preserve full TLS validation and uncoloured redirected output.
- Show a concise observed runtime breakdown with `--debug`, counting overlapping
  work once; move individual trace timings behind `--debug --verbose`.

## [0.2.5] - 2026-11-02

### Changed

- Simplify test output to nine key/value fields: hostname, relay/port, AD
  domain, user, sender mail, credential source, transport security,
  authentication result, and total wall-clock runtime. Failures and warnings
  remain visible separately; an AUTH success does not hide cleanup failures.
- Upgrade the AD SDK to `v0.5.0` and add `--test --debug` discovery-history and
  step-timing tables without reporting probes. Show actual observed per-protocol
  replies and average reply durations, distinguish canceled/untested work,
  and label SSPI native KDC observations as OS-managed/unavailable. Verbose
  event streaming remains independent of debug tables.

## [0.2.4] - 2026-11-02

### Changed

- Render important test results in a rounded go-pretty summary table for CLI
  and library, with terminal-only status colours respecting `NO_COLOR` and
  `TERM=dumb`. Keep failures/warnings visible and move routine per-query
  DNS/SDK events to live `--verbose` output. Preserve report-write failures.
- Upgrade the AD SDK to `v0.4.2` and use optimistic DNS qualification for
  CLI-owned AD clients: retain AD namespace checks but resolve actual required
  internal/external names and aliases without upfront external recursion probes.
- Enable explicit, bounded supplementary DNS failure diagnostics only in
  `--test`, before failed AD-attempt cleanup and after relay-resolution failure.
  Preserve original lookup errors and SDK skip/deadline/cancellation rules;
  report actual probes separately from normal lookups. Normal sends and
  application-owned library policies/hooks remain unchanged.

## [0.2.3] - 2026-11-02

### Changed

- Upgrade the AD SDK to `v0.4.0` and simplify `--test` DNS output to one
  per-question summary with the queried name/type, total race duration,
  winning server/port/transport, actual distinct server count, outcome, and
  purpose. Failures remain visible; consensus negatives do not invent a winner.
- Move low-level DNS operation/exchange details behind `--verbose` and include
  correlation IDs, attempt counts, and response details in verbose summaries.
  DNS summaries intentionally reveal query names and topology in test mode;
  normal submission and application-owned library observation hooks are unchanged.

## [0.2.2] - 2026-11-02

### Fixed

- Continue SMTP AUTH when GSSAPI mutual authentication returns a nil output
  token, sending the required empty response instead of ending authentication
  before SASL negotiation. Reject empty signed SASL selections and report
  success only after the relay confirms authentication.
- Attribute a final SMTP `535` rejection to AUTH instead of reporting a
  misleading QUIT failure. The correction applies to both CLI and library.

## [0.2.1] - 2026-11-02

### Fixed

- Upgrade the AD SDK to `v0.3.0` and confine canonical-user LDAP searches to
  the verified naming context, suppressing continuation referrals without
  following them. RootDSE discovery remains unscoped; strict paging, complete
  results, and verified protection are preserved for both CLI and library.

### Compatibility

- Canonical-mail lookup is confined to the selected naming context, not a
  forest-wide search. Unsupported critical controls and unexpected referrals
  remain explicit failures; the shared AD client's policy and hooks are
  unchanged. Live Windows/AD verification is still required.

## [0.2.0] - 2026-11-02

### Added

- Add the importable `github.com/otuschhoff/ztmail` library with `New`, `Send`,
  and no-email `Test`, borrowing an application's existing AD client.
- Return selected identity/envelope details, confirmed acceptance, structured
  post-acceptance warnings, and an `ErrDeliveryUncertain` retry-safety sentinel.
- Support concurrent submissions with independent credential leases, SMTP
  connections and GSSAPI contexts; never close the application-owned AD client.

### Changed

- Move the executable to `cmd/ztmail` and share message, LDAP, DNS/GSSAPI and
  SMTP/TLS implementation between CLI and library. Direct CLI builds now use
  `go build ./cmd/ztmail`; Makefile builds preserve existing binary names and
  version metadata. Historical tag release metadata remains supported.

### Compatibility

- The module path is now `github.com/otuschhoff/ztmail`. Existing CLI binaries,
  flags, authentication behavior and release filenames are preserved; source
  builds must target `./cmd/ztmail` rather than the repository root.
- The library requires an application-owned `adclient.NewAD` client and an
  explicit AD domain. It does not discover local credentials, prompt for
  passwords, replace owner observation hooks, or close the shared AD owner.
- A confirmed DATA acceptance remains successful even if QUIT/security cleanup
  produces warnings. An uncertain DATA outcome must not be blindly retried.

## [0.1.4] - 2026-11-02

### Fixed

- Upgrade the AD SDK to revision `1a78ba528554` to accept valid unpaged
  RootDSE/base-object LDAP responses during canonical-mail lookup, while
  preserving strict subtree paging and verified LDAP protection.

### Changed

- Upgrade the official GitHub Actions to Node.js 24.
- Pin all CI jobs to Ubuntu 26.04 instead of the moving `ubuntu-latest` label.
- Require a curated changelog entry for each new version tag and publish that
  entry on the GitHub release page, including on release reruns.

## [0.1.3] - 2026-11-01

### Added

- Add `--test` to check AD discovery, credentials, canonical mail lookup, relay
  DNS resolution, TLS, and SMTP GSSAPI authentication without reading a message
  or sending `MAIL FROM`, `RCPT TO`, or `DATA`.
- Report the selected principal, credential source, domain/realm, relay/SPN,
  and SDK-observed DNS, LDAP, and Kerberos servers and connected peers.
- Cover no-email authentication, STARTTLS, implicit TLS, certificate rejection,
  cleanup failures, and concurrent diagnostics with regression tests.

### Changed

- Upgrade the AD SDK to support server-attributed protocol exchange diagnostics.
- Treat QUIT, credential/security cleanup, and diagnostic-output failures as
  test failures while preserving normal sendmail-style submission behavior.

### Limitations

- Cached results and tickets produce no new network exchange. Windows SSPI's
  OS-managed KDC traffic cannot be observed by the SDK.
- `--test` verifies authentication, not sender/recipient acceptance or DATA
  submission permissions.

## [0.1.2] - 2026-11-01

### Added

- Add opt-in `--password-prompt` fallback after configured keytabs, FILE
  credential caches, and Windows SSPI fail.
- Show an editable current-user principal guess; honor a pinned `--principal`.
- Read passwords without echo from the controlling terminal, never message
  stdin, and use the AD SDK to acquire TGTs and service tickets in memory.

### Changed

- Allow both keytab and cache options when password fallback is enabled.
- Apply per-stage network timeouts without counting interactive credential
  input. Preserve strict source selection when fallback is not enabled.
- Upgrade the AD SDK for password-based Kerberos credentials.

### Limitations

- The SDK retains the password in memory until its credential owner closes.
  Go does not guarantee zeroization of immutable strings or runtime copies.
- Cancellation of an already-blocked terminal read may require input or EOF.

## [0.1.1] - 2026-11-01

### Added

- Automatically publish tagged GitHub releases containing six binaries and
  `SHA256SUMS`, with a manual workflow option to rebuild existing tags.

### Fixed

- Explain malformed RFC 5322 headers and the required blank line separating
  headers from the body, explicitly stating that the gateway received nothing.
- Validate header/separator structure before general message parsing, with
  LF/CRLF regression coverage.
- Read the semantic version from the checked-out source in CI instead of
  hard-coding the initial version.

## [0.1.0] - 2026-11-01

### Added

- Initial sendmail-style command-line client with Cobra flags and SMTP Kerberos
  SASL GSSAPI authentication, required STARTTLS by default.
- AD domain/realm discovery and the default `mailgw.<host-domain>` relay,
  with explicit overrides.
- AD SDK-managed DNS, Kerberos, LDAP, keytab principal selection, read-only
  FILE caches, and Windows SSPI, without external `kinit` or `krb5.conf`.
- Canonical AD sender lookup and rewriting, explicit sender overrides,
  header-derived recipients, and removal of Bcc headers.
- CGO-free Linux, Windows, and macOS binaries for amd64 and arm64, with UTC
  build time and seven-character commit SHA version metadata.

### Fixed

- Correct GitHub Actions credential-helper argument handling for private
  dependency downloads.
