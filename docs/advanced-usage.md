# Advanced usage reference

[README](../README.md) | [Advanced usage](advanced-usage.md) | [Diagnostics](diagnostics.md) | [Implementation](implementation.md) | [Go library](library.md) | [Build and release](build.md)

## Defaults and discovery

For a machine named `worker.corp.example.com`:

| Setting | Default |
| --- | --- |
| Host DNS domain | `corp.example.com` |
| AD Kerberos realm | `CORP.EXAMPLE.COM` |
| Relay | `mailgw.corp.example.com` |
| Port | `25` |
| Service principal (SPN) | `smtp/mailgw.corp.example.com` |
| TLS | Required STARTTLS, certificate/hostname verified, TLS >= 1.2 |
| Envelope sender and From | Explicit `-f`, saved default, then canonical AD mail |
| DNS bootstrap | OS DNS servers, discovered by adclient |
| DNS diagnostic probe zone | `example.com` (outside the AD domain; used only for eligible `--test` failures) |
| Canonical LDAP read | Immediate racing across up to 8 discovered DCs |

Domain inference uses local host configuration, without ambient DNS queries.
Discovery uses the host FQDN. Linux and macOS additionally
use the first suffix from the last `search`/`domain` directive in
`/etc/resolv.conf`; Windows reads the machine's primary DNS suffix using
`GetComputerNameExW`, not the logged-in user's domain. Search suffixes
are heuristics: specify `--domain` on multihomed hosts, containers, or
machines whose resolver search domain differs from their AD domain.
Discovery fails explicitly if no domain is available.

Override with `--domain`, `--realm`, `--relay`, `--port`, `--hostname` (EHLO),
and/or `--spn`. The relay must be a DNS hostname, not a URL, IP literal, or
`host:port`. The SPN must be registered to the relay's AD service account;
an alias may require an explicit `--spn`.

The SDK discovers AD DNS servers from OS resolver configuration and qualifies
their AD namespace service, then uses that DNS path for DC/KDC and relay
resolution. CLI-owned clients select `QualificationOptimistic`: resolve actual
required internal/external names and alias targets without advance proof of
external recursion. Successful lookups do not trigger synthetic recursion
probes, including during topology refresh. Namespace and response validation
remain enforced. There is no application
`net.DefaultResolver`, alternate LDAP client, or direct Kerberos network client.
CLI-owned clients use the SDK's default liberal, IPv4-first host resolver for
bootstrap, discovery and application lookups. Valid IPv4/A addresses remain
usable when IPv6/AAAA replies are malformed, time out or otherwise fail.
IPv6-only hosts remain supported. Failed-family evidence is retained in SDK
lookup metadata; cancellation, overall deadlines, namespace restrictions and
qualification-proof requirements still apply.
Override bootstrap with repeatable `--dns-server IP[:port]` (IPv6 ports require
brackets); this disables OS bootstrap fallback.
Numeric endpoint syntax, nonzero ports and usable unicast addresses are
validated before message input, host discovery, credential prompts or AD/network
work. Invalid DNS configuration therefore takes precedence over malformed
message input. Local-only sender show/set/unset actions still ignore unused AD
settings.
Configure an external
`--dns-probe-zone` if `example.com` is in your AD domain or unsuitable for your
DNS policy. This zone is used only for optional failure diagnostics in `--test`,
not for normal sends or server admission. Such probes can generate upstream
external DNS traffic. Bootstrap servers are discovery hints, not automatically
trusted AD data servers. Library clients retain the qualification policy and
diagnostic configuration of their application-owned AD client.

## Operational logging

`--log-level off|debug|info|warn|error` controls optional standard-library
`log/slog` records; the default is `off`. `--log-format text|json` selects
the record format, with `text` as the default. Both are independent of
`--verbose` and the report-only `--debug`, and work for ordinary submissions.

```sh
ztmail --log-level debug --log-format json -oi -t < message.eml
ztmail --test --log-level info
```

Records go to stderr using an invocation-owned logger, never a process-global
logger. Debug records describe AD SDK operations/exchanges, relay lookup and
connection attempts. Info records describe successful SMTP completion; warnings
flag uncertain acceptance or accepted-message output failures. Returned errors
remain the caller's responsibility: failure metadata is available at debug level
without duplicating raw error chains or SMTP peer replies.

Prompts, actionable errors, verbose status and diagnostic reports retain their
existing checked-output behavior. `--log-format json` does not turn these other
outputs into JSON; stderr can contain both logs and ordinary diagnostics.
`--testmail` attachments are unchanged and do not contain operational logs.
Required-output failures still stop unsafe work or retain the accepted/no-retry
classification. Optional logging-sink failures never change delivery results or
trigger fallback/retry; applications needing log-sink error reporting must
provide an appropriate handler.

Records exclude passwords, authentication tokens, message headers/bodies and
sender/recipient addresses. They can contain internal relay/DC names, addresses,
protocol metadata and timings; review them before sharing. Custom library
handlers must be prompt and concurrency-safe, as with other borrowed callbacks.
See [library logger injection](library.md#operational-logging).

## Certificate authentication and server trust

`--auth gssapi` is the unchanged default; `--cred-source` selects only the
Kerberos credential source. Select `--auth mtls` for certificate-only TLS,
or `--auth mtls-external` for TLS plus a mandatory SMTP AUTH EXTERNAL 235.
The relay must request the certificate and configure client-CA validation,
identity mapping and submission authorization. `mtls` cannot independently
observe the latter policies. A GSSAPI-only relay does not support EXTERNAL;
there is no combined mTLS-GSSAPI mode or cross-mechanism fallback.

Both certificate modes require `--client-cert` (PEM leaf then intermediates)
and `--client-key` (matching unencrypted signing key). Unix keys must be
owner-private regular files; on Windows use restrictive filesystem ACLs.
No ambient certificate-store discovery, decryption prompt, key export or
hidden reload is performed. New invocations load rotations; library users
construct a new mailer with an immutable concurrency-safe signer.

Sender precedence is `-f` then the saved default; missing sender or known
argument/header recipients is an error. No certificate-derived or canonical AD
mailbox is inferred. `-f '<>'` preserves original sender headers and the null
envelope. `--test` needs no sender/recipients and sends no envelope;
`--testmail` needs a non-null configured sender and explicit recipients.
Neither reads stdin. The SDK still discovers/qualifies AD DNS and resolves the
relay, but no credentials, SSPI, password prompt, tickets or LDAP are used.
Explicit source/keytab/cache/principal/realm/SPN, LDAP-only and native
sendmail-path flags conflict, including explicitly supplied default values.
Native fallback never applies.

### Server root stores and CA policy

These settings affect SMTP server verification in **all** authentication modes,
not LDAP or the relay's client-CA trust:

| Options | Effective roots |
| --- | --- |
| No bundle/mode, or `--tls-ca-mode system` | System roots only; a bundle with explicit system mode is rejected |
| `--tls-ca roots.pem` (default append), or explicit `--tls-ca-mode append` | System roots plus the required PEM CA bundle |
| `--tls-ca roots.pem --tls-ca-mode replace` | Only the required nonempty PEM CA bundle; no system fallback |

Malformed PEM, invalid CAs, empty bundles and unavailable root stores are errors.
Each CA bundle entry is validated in order: an invalid block before or between
valid certificates, nested/mismatched markers, PEM headers and trailing garbage
are rejected rather than skipped. Whitespace-separated LF/CRLF bundles, with
or without a final newline, remain supported.
TLS remains at least 1.2 with relay-hostname/SNI verification, even when dialing
SDK-resolved numeric addresses. `--tls off` rejects certificate/trust options.

Repeat the following flags to allow/deny certificate-DER or SubjectPublicKeyInfo
SHA-256 digests (32 bytes, hex, case-insensitive, optional colons):

- `--tls-ca-allow-cert-sha256 DIGEST`
- `--tls-ca-allow-spki-sha256 DIGEST`
- `--tls-ca-deny-cert-sha256 DIGEST`
- `--tls-ca-deny-spki-sha256 DIGEST`

Allow-lists restrict the selected **trust anchor**; selectors never add trust.
Deny-lists reject any participating CA/anchor, even an allowed anchor. A valid
alternative path can win; unrelated peer certificates are not policy inputs.
SPKI selectors survive renewal with the same key; certificate selectors do not.
There is no subject-name substring policy or CRL/OCSP revocation claim.

### Deliberately insecure exceptions

Strict verification is the default. Neither option is a blanket bypass:

```sh
# Seven-day maximum server-leaf expiry grace, never an unlimited waiver:
ztmail --tls-ca roots.pem --tls-ca-mode replace \
  --insecure-tls-allow-expired-server-cert-for 168h --test

# Explicitly allow a valid supplied path to an untrusted anchor:
ztmail --tls-ca roots.pem --tls-ca-mode replace \
  --insecure-tls-allow-server-certificate-with-unverifiable-issuer --test
```

The examples use the default GSSAPI mechanism; add the certificate-mode flags
above when appropriate. The CLI duration must be positive; omit it to disable
(library zero disables). Exactly the grace limit is allowed; one nanosecond
beyond fails. Hostname, NotBefore, CA/intermediate validity, signatures,
constraints, EKU and CA allow/deny checks remain required. The issuer exception
requires a signature-valid supplied path/provisional anchor or a genuinely
self-signed leaf; missing necessary issuer material and forged paths fail.
Both exceptions compose only these two named waivers.

Expiry grace supports system/append/replace roots on Linux. With native
Windows/macOS/iOS root verification it requires `replace`; system/append
returns an explicit unsupported-feature error. No clock rewind or process-wide
trust override is used. Configuring an exception always warns; actual use
records a separate warning, fingerprint, expiry age/limit and untrusted-anchor
status. An issuer-untrusted server can learn the client certificate:
this is an explicit reduction in server identity assurance. Key strength
cannot restore that trust.

See [diagnostics/schema v2](diagnostics.md#schema-v2-migration-and-certificate-evidence)
and the [design's approved validation limitations](mtls-design.md#approved-platform-scope-amendment).
Real relay authorization, native Windows/macOS execution and the privileged
CLI DNS fixture were not verified in the development environment.

## LDAP read racing

The CLI uses the SDK's complete, single-use read racing for canonical mail
lookup by default. Up to eight eligible LDAP DCs are started immediately,
including numeric-address connection, verified TLS, GSSAPI bind, RootDSE and
user search. Each candidate obtains its own verified `defaultNamingContext`;
its scoped user lookup stays on that same DC. Fewer candidates are used when
discovery/admission supplies fewer servers.

```sh
# Reduce the maximum concurrent DC candidates (accepted range: 1-8):
ztmail --ldap-race-candidates 3 -oi -t < message.eml

# Keep ordinary SDK LDAP selection and session reuse instead:
ztmail --no-ldap-race -oi -t < message.eml
```

The first complete lookup wins, including a complete "not found" or ambiguous
result. ztmail does not hunt for a favorable replica, merge entries, chase
referrals, or accept partial pages. Unsupported critical naming-context controls
remain errors; protection is never silently removed. Losers are canceled and
drained, and the racing view is closed before lookup returns. Cleanup failures
are returned explicitly. Racing increases cold connection/authentication
fan-out, not the number of SMTP submissions or the existing Kerberos race limit.

This applies to normal sends, `--test`, `--testmail`, and
`--set-default-from-ad` whenever canonical mail is needed. An explicit/saved
sender skips LDAP only when the authenticated user's own recipient address is
not needed. There is no race or LDAP network I/O for a skipped lookup.
The Go library is opt-in: `Options.LDAPRaceCandidates: 0` preserves ordinary
reads; values 1-8 enable the same helper. See [library ownership](library.md#ownership-defaults-and-concurrency).

## Credentials

### Linux, macOS, or Windows: keytab

```sh
./dist/ztmail-linux-amd64 \
  --keytab /etc/ztmail/mailer.keytab \
  --domain corp.example.com -oi -t < message.eml
# Restrict selection to one identity and explicitly override the sender:
./dist/ztmail-linux-amd64 \
  --keytab /etc/ztmail/mailer.keytab --principal mailer@CORP.EXAMPLE.COM \
  -f automation@corp.example.com -oi -t < message.eml
```

Without `--principal`, distinct single-component account principals in the
selected realm are tried in file order: user names and machine-account names
such as `HOST$@REALM`. Service-form/SPN names are ignored, including
`smtp/relay@REALM`, `ldap/dc@REALM` and `host/fqdn@REALM`. An explicitly supplied
`--principal` is still honored, including a service principal.
Multiple encryption keys for one identity count as one
candidate. Selection requires credential acquisition and an SMTP service
ticket; by default it also requires an authenticated LDAP lookup with a valid,
unique canonical mail address. A matched AD computer account without mail
instead produces a warning and retains its authenticated credentials; user
mailbox requirements and real directory/cleanup failures stay strict.
See [host testmail behavior](diagnostics.md#send-a-diagnostic-test-email).
Failed attempts are cleaned up before trying
the next candidate. Skipped identities produce warnings; if all fail, the
error retains every failure. Capacity, owner-close, cleanup failure, or the
overall deadline stops probing. SMTP submission itself is never replayed.

An explicit principal disables probing other identities. Its realm must match
`--realm` or the inferred realm. Principals in other realms are not tried:
the combined AD client is scoped to one domain/realm. Use AES-enabled AD
accounts; software SMTP contexts support AES128/AES256 RFC 4121 wrap tokens,
not legacy RC4/DES tokens.

**No krb5.conf is required or read.** `KRB5_CONFIG` is ignored and the former
`--krb5-config` flag is removed. The SDK discovers KDCs through its AD DNS path
and owns its in-memory ticket configuration and cache. ztmail never launches
external `kinit` commands, writes a keytab, exports a TGT, or writes an external
credential cache. DNS and Kerberos clock synchronization must work.

### Linux, macOS, or Windows: existing FILE credential cache

```sh
./dist/ztmail-linux-amd64 --ccache /path/to/existing.ccache -oi -t < message.eml
```

`--ccache` is an alternative to `--keytab`, not an output file. Optional `FILE:`
prefixes are accepted; relative paths are resolved before passing them to the
SDK. Linux and macOS default to `KRB5CCNAME` or `/tmp/krb5cc_<uid>` when no keytab is
specified. Explicit cache mode on Windows requires `--ccache` or `KRB5CCNAME`.
Only FILE caches are supported, not DIR, KCM, or KEYRING. An external provisioner
must supply a valid cache with an unexpired TGT. It is read-only and is not
renewed. Its default principal is the authenticated identity; an optional
`--principal` constrains that identity rather than switching it.

Protect keytabs and caches as credentials. The SDK applies bounded private-file
reads; on Linux use owner-private regular files (for example mode `0600`).
Cache/keytab identities must match the selected AD realm; arbitrary cross-realm
and directory referral routing are not inferred.

### Windows: integrated SSPI

Windows defaults to the logged-in user's credentials, with no keytab or cache:

```powershell
Get-Content -Raw .\message.eml | .\dist\ztmail-windows-amd64.exe -oi -t
Get-Content -Raw .\message.eml | .\dist\ztmail-windows-amd64.exe `
  --cred-source sspi --domain corp.example.com --relay relay.corp.example.com -t
```

For byte-preserving file redirection on Windows, use Command Prompt:

```bat
dist\ztmail-windows-amd64.exe --cred-source sspi -oi -t < message.eml
```

The SDK obtains the current Windows logon principal through SSPI and uses it
for both LDAP and SMTP Kerberos authentication. `--principal`, if supplied,
must match that identity. `--realm` constrains the identity/domain rather than
switching Windows identities or overriding Windows ticket routing.
Verified SMTP TLS state is passed to the SDK for SSPI channel binding.
No NTLM fallback occurs. Windows SSPI requires an appropriate domain logon,
reachable domain controllers, and the registered SMTP SPN.

`--cred-source auto` chooses an explicit keytab first, then explicit PKINIT
(`--pkinit-cert` / `--pkinit-key`), then an explicit cache, then
Windows SSPI or the non-Windows default FILE cache. Use `--cred-source keytab|pkinit|ccache|sspi` to
require a backend. Explicit backends never try other credential backends on
failure; eligible Linux CLI failures may instead use the documented native
sendmail path with a warning.

### Kerberos PKINIT (certificate-based TGT acquisition)

```sh
./dist/ztmail-linux-amd64 --cred-source pkinit \
  --pkinit-cert /etc/ztmail/user.pem --pkinit-key /etc/ztmail/user.key \
  --pkinit-ca /etc/ztmail/kdc-ca.pem -oi -t < message.eml
```

PKINIT acquires a Kerberos TGT from the Active Directory KDC using an X.509
client certificate and owner-private key (`--pkinit-cert`, `--pkinit-key`), then
uses standard SMTP `AUTH GSSAPI` and canonical AD mailbox lookup. Use
`--pkinit-ca` to append custom KDC CA roots to the system trust store. Unlike
`--auth mtls` / `--auth mtls-external` (`--client-cert` / `--client-key`),
PKINIT authenticates to Kerberos rather than presenting a TLS client certificate
to the SMTP relay; `--pkinit-*` flags cannot be combined with `--auth mtls*`.

### Opt-in password fallback

```sh
./dist/ztmail-linux-amd64 --password-prompt -oi -t < message.eml
# Pin the password identity instead of accepting an editable guess:
./dist/ztmail-linux-amd64 --password-prompt \
  --principal alice@CORP.EXAMPLE.COM -oi -t < message.eml
```

`--password-prompt` requires `--cred-source auto`. It first tries the configured keytab
(including its principal candidates), then configured PKINIT credentials, then a
configured/default FILE cache, then Windows SSPI. Only if those methods fail does
it prompt for a password. Successful earlier methods never prompt. With this flag,
`--keytab`, `--pkinit-cert`/`--pkinit-key`, and `--ccache` may be provided to try
them in that order; without it, the original mutually exclusive, no-fallback
source policy remains unchanged.

When password fallback succeeds, its introductory notice is sufficient:
earlier credential-source failures are not repeated as failures/warnings in
the concise report or normal send output. Use `--verbose` for those details.
If password fallback fails, the original source errors remain part of the final
error. Structured DNS failures during AD setup are summarized by query type,
server and cause; use `--verbose` for the full credential/Kerberos error chain.
Unrelated warnings and later SMTP/cleanup failures are still reported.

An error such as `AAAA query via 127.0.0.1:53: malformed DNS response:
incomplete negative proof` means DNS discovery failed, not that AD rejected the
password. AAAA is an IPv6 address query. An empty response without the required
SOA evidence is malformed, but with SDK v0.8.2 and later it no longer discards a working
IPv4/A result. If the overall lookup still fails, check local DNS forwarding or try
`--dns-server` with an AD-capable DNS server's numeric IP. Do not use a public
resolver for private AD names. For a no-email diagnostic run:

```sh
ztmail --test --password-prompt --dns-server 192.0.2.53 --verbose
```

Replace `192.0.2.53` with your actual DNS server IP. If verbose errors include
`https://operation.invalid/KdcProxy`, that is an internal SDK routing marker,
not a configured HTTP proxy or a hostname to add to DNS.

The prompt shows a guessed `current-user@REALM` principal. Press Enter to accept
it or type a replacement account, optionally including `@REALM`. An explicit
`--principal` is shown and enforced without offering interactive replacement.
The password principal must remain in the configured/discovered realm; use
`--realm` to select a different AD realm before starting the program.

Credentials are read from the controlling terminal (`/dev/tty` on Linux/macOS,
`CONIN$`/`CONOUT$` on Windows), never from message stdin. Password echo is disabled;
passwords are not accepted in command-line flags or printed in logs. A missing
terminal, EOF, an empty password, or failed authentication produces an explicit
error. There are no automatic password retries, avoiding repeated lockout-prone
attempts. Fatal cancellation, credential-capacity, or cleanup errors stop fallback.

The AD SDK obtains a TGT from the supplied password, then obtains SMTP/LDAP
service tickets and performs the same canonical-mail lookup and SMTP GSSAPI
authentication. No external commands or credential-cache writes are used.
The prompt byte buffer is cleared after use. The SDK retains an in-memory Go
password string for on-demand TGT reacquisition until its credential owner closes;
Go does not guarantee zeroization of immutable strings or runtime copies.

Interactive input does not consume the network timeout. With
`--password-prompt`, `--timeout` applies separately to each existing credential
source stage, the password-based AD stage, and SMTP submission. Cancellation is
checked before and after terminal reads; an already-blocked terminal read may
need input/EOF to return. Without the flag, the existing overall AD/SMTP timeout
is unchanged.

## Sender configuration

Sender precedence is explicit `-f` > saved default > canonical AD mail. The
selected mailbox becomes the envelope sender and From/Sender headers.
`-f '<>'` preserves the original sender headers and uses a null envelope.
An override skips canonical lookup only when recipients are already known;
self-recipient fallback in normal submission requires the authenticated
canonical mailbox. CLI testmail has a narrow exception for LDAP-confirmed
hosts without mail: a non-null configured sender becomes the recipient when
none was supplied, with an explicit warning. Sender overrides do not create
or save an AD mailbox.
For LDAP lookup, primary-address selection and rewriting details, see
[the implementation guide](implementation.md#canonical-sender-lookup-and-rewriting).

### Saved default sender

```sh
ztmail --set-default-from alice@example.com
ztmail --set-default-from-ad
ztmail --show-default-from
ztmail --unset-default-from
```

The address is stored as one plaintext mailbox plus a newline in
`$XDG_CONFIG_HOME/ztmail/default-from.txt` on Linux, defaulting to
`~/.config/ztmail/default-from.txt`. Windows uses
`%APPDATA%\ztmail\default-from.txt`; macOS uses
`~/Library/Application Support/ztmail/default-from.txt`.
The file contains no credentials. New directories/files use user-only Unix
permissions, and writes use a temporary file in the same directory before
replacement. Setting again replaces the old default; unsetting a missing file
is harmless. Malformed or unreadable files are errors rather than silently
ignored. Explicit `-f` bypasses reading the saved file.

Manual set, show and unset do not read message stdin or contact AD/the relay.
`--set-default-from-ad` looks up the canonical mailbox once and stores it only
after successful lookup and credential cleanup. It uses `--cred-source auto`
and automatically permits password prompting if existing keytab/cache/SSPI
credentials are unavailable; `--keytab`, `--ccache`, `--principal`, `--domain`,
`--realm`, `--dns-server` and `--ldap-ca` apply as usual. This action obtains
only the tickets needed by LDAP, not an SMTP ticket, and does not contact the
mail gateway. Normal submissions still never prompt unless
`--password-prompt` is explicitly supplied.

The saved address is a sender override, not an authenticated identity or a
self-recipient substitute. It skips canonical LDAP lookup only when recipients
are already known; the user's canonical AD mailbox is still required for
self-recipient fallback. Management actions are mutually exclusive and cannot
be combined with recipients, `-f`, `-t`, `--test`, `--testmail` or `--debug`.

### Linux host-sendmail fallback

For normal Linux submissions, fallback is enabled by default when no usable
credentials can be acquired, the host AD domain cannot be discovered, or relay
DNS lookup/TCP connection fails. Disable it with `--no-sendmail-fallback`.
`--sendmail-path /absolute/path/to/sendmail` explicitly selects the native
executable; otherwise ztmail tries `/usr/sbin/sendmail`, `/usr/lib/sendmail`,
`/sbin/sendmail`, then `/usr/libexec/sendmail`. It never searches `PATH`, and
rejects its own executable, including symlink/hardlink aliases, to prevent
recursion when installed under the name sendmail. A child-process environment
guard also prevents recursive fallback through separately installed copies.

Fallback never follows SMTP/TLS/authentication rejection, uncertain DATA,
credential-owner cleanup/capacity errors, caller cancellation, or AD
configuration/post-acquisition errors. A failed explicitly requested password
prompt/authentication also remains an error. If any credential attempt has
already failed after acquisition, earlier missing-credential errors do not
make fallback eligible. `--test`, `--testmail`, AD-default management, Windows,
macOS and the Go library never use this fallback.

The same message validation, dot-input handling, recipient extraction and
Bcc stripping run before native submission. Without credentials, no canonical
AD sender is guessed: original From/Sender are preserved unless `-f` or a
saved default explicitly selects a rewrite. A known canonical sender is
retained when only the relay is unreachable. `-f '<>'` always preserves headers
and is forwarded as a null envelope sender.

Native sendmail receives `-i`, an optional `-f`, `--` and the validated
recipients, not `-t`; the already-prepared message goes directly to its stdin
without a shell. If the host domain is unknown, simple local aliases such as
`root` are permitted in recipient arguments; otherwise unqualified arguments
retain their normal AD-domain qualification. Headers require full mailbox
addresses. File, pipe and include recipients are rejected. With neither
explicit/header recipients nor an authenticated canonical mailbox, fallback
fails rather than inventing a self-recipient. Use a fully qualified sender
override if the host domain cannot be discovered.

A warning identifies native fallback. The process gets a fresh `--timeout`
budget, but caller cancellation/deadlines still apply. Exit zero means the
host MTA accepted the message, possibly into its queue, not that a mailbox
received it. Failure after native process startup is conservatively reported
as uncertain: check local MTA logs/queue before retrying. Native failure retains
the original AD/relay error. ztmail never submits again automatically.

## Sendmail compatibility

Input is a complete RFC 5322 message on stdin, with a blank line separating
headers and body. `Date`, `Message-ID`, and MIME content must be supplied by the
caller. From/Sender rewriting follows the policy above.

For interactive input, press Enter twice after the last header to insert that
blank line, then type the body and finish with a line containing only `.`:

```text
Subject: test

This is a testmail
.
```

Press Ctrl+C to cancel while waiting for message input, including when started
without arguments or when a pipe remains open. The CLI exits with an error
without acquiring credentials or submitting a partially entered message.

Without the blank line, body text is interpreted as another header. A formatting
error reports the offending line and how to correct it; the message is rejected
locally before any AD authentication or SMTP submission.

```sh
printf 'From: Alice <alice@corp.example.com>\nTo: bob@corp.example.com\nSubject: Test\n\nHello\n' |
  ./dist/ztmail-linux-amd64 -oi -t
```

- Positional arguments are envelope recipients; unqualified CLI addresses
  such as `bob` are qualified with the host domain.
- `-t` adds recipients from `To`, `Cc`, and `Bcc`. When Resent fields exist,
  only the newest contiguous Resent block's recipients are selected.
  Header recipient syntax must use complete RFC mailbox addresses.
- Supported quoted local-parts, for example `-f '"a b"@corp.example.com'`, retain
  required quotes/escapes in MAIL/RCPT commands, saved senders and native
  sendmail arguments. Unnecessary quotes are normalized consistently.
  Native file/pipe/include-target restrictions still apply.
- All `Bcc` and `Resent-Bcc` fields, including folded continuation lines, are
  removed from the transmitted message even without `-t`. Other header bytes
  (except From/Sender) and body content are preserved, apart from SMTP
  line-ending normalization.
- Header names must be RFC 5322 `ftext`: printable ASCII other than `:`.
  Whitespace/control/non-ASCII names, including `Bcc :` or `Bcc` followed by a
  tab before `:`, fail locally before authentication/submission, not by
  attempting to normalize them.
- Without positional recipients, headers are read automatically as with `-t`.
  If neither supplies recipients, the authenticated user's canonical AD mail
  becomes the recipient, independently of any sender override. A missing or
  invalid canonical address fails explicitly. Test mode still sends no mail.
- With `-t`, CLI and header recipients are combined; exact duplicates are removed.
- `-f address` overrides both the envelope sender and message From/Sender.
  `-f '<>'` sends a null envelope sender without rewriting sender headers.
- `-i` or legacy `-oi` preserves lone-dot lines; otherwise a line containing
  only `.` terminates input. SMTP dot-stuffing is handled automatically.
- `-F name` is accepted for caller compatibility, but does not change headers.
- `-v` prints status to stderr, never the message or authentication tokens.
- `--` ends flag processing, as in other Cobra commands.

Only the documented sendmail subset is implemented. Native Linux fallback
delegates to a separately installed MTA; ztmail itself implements no queue management,
daemon modes, aliases, local delivery, DSNs, arbitrary `-o` options, and a local
retry spool are not implemented. Unknown options fail rather than being ignored.
The tool is not a setuid program or a complete drop-in MTA replacement.

## Transport and failure behavior

Relay TCP connections use SDK-resolved numeric unicast addresses sequentially.
Nonfinal addresses receive at most 750 ms each (or a smaller share of the
remaining operation deadline); the final/single address retains the remaining
budget. Canceled attempts end before the next starts. There is no connection
race, authentication fallback to another address after TCP success, or SMTP
replay. Starting a second attempt within the controlled one-second target is
not a guarantee of real-network TLS, authentication or delivery latency.

Input/message/header/recipient lengths remain unrestricted. The CLI buffers
the message; `--timeout` does not cap memory or forcibly stop a blocking input
reader, writer or signer. Wrapper services must reject over-limit ingestion
before preparing/submitting a message and bound concurrent operations.
Never submit silently truncated input. See
[caller admission and resource bounds](library.md#caller-admission-and-resource-bounds)
for queues, borrowed owners, observation memory and no-retry outcome guidance.

In default GSSAPI mode the relay must advertise **AUTH GSSAPI** after TLS. Mutual Kerberos
authentication and the signed SASL security-layer negotiation are mandatory.
The client selects the SASL **no security layer** option; TLS protects the
subsequent SMTP envelope and message. Relays requiring a SASL
integrity/confidentiality layer rather than TLS are not supported.

- Default: `--tls required` (STARTTLS); no downgrade if unavailable.
- Port 465: `--tls implicit --port 465`.
- Explicit opt-out: `--tls off`. This authenticates with Kerberos but exposes
  the message and envelope in plaintext; only use on a suitably protected network.
- Uses system-trusted CA certificates; there is no certificate-verification bypass.
- `--timeout 60s` supplies the context-aware AD/SMTP operation deadline after
  message input. Individual SDK operations also have their own timeouts.
  Opt-in password fallback uses the per-stage timeouts described above;
  eligible native fallback gets a fresh stage budget while retaining caller
  cancellation. Message input, principal/password input and synchronous CPU
  work are not covered by a strict end-to-end wall-clock guarantee.
- Owned AD/racing sessions are awaited with a separate, cancellation-detached
  five-second cleanup context. Arbitrary writer/reader/signer or synchronous
  cleanup methods cannot be forcibly interrupted by a Go context. The private
  CLI message-reader isolation can return on cancellation, but its underlying
  `Read` can remain blocked until the input owner releases it. Principal and
  password terminal reads are synchronous: context checks before/after them
  do not guarantee interruption of an in-progress terminal call.

Normal submission/testmail exits zero after relay DATA acceptance or eligible
host-sendmail exit zero, provided required local output succeeds. No-email
`--test` exits zero after successful checks and report output, without sending
an envelope. Unrecovered validation, credential, authentication, recipient,
submission or required-output failures exit nonzero.
All recipients must be accepted before DATA is sent. A failed QUIT or credential
cleanup after confirmed acceptance remains a warning if it can be reported.
Failed required output before acceptance aborts before the next submission
stage. Failed status/warning output after confirmed acceptance reports
**accepted; do not retry**, even though the command exits nonzero; an output-only
failure is not uncertain DATA and never enables native fallback or replay.
A lost connection during DATA/final acknowledgement can still leave delivery
uncertain; the error says so. There are no automatic retries.
