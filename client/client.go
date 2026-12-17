// Package client submits RFC 5322 messages using SMTP GSSAPI, mTLS, or
// mTLS + SASL EXTERNAL and a borrowed AD client. It never prompts for
// credentials or closes the supplied AD owner.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/ztmail/internal/mail"
	"github.com/otuschhoff/ztmail/rfc5322"
)

// ErrDeliveryUncertain means DATA was started but message acceptance could not
// be confirmed. Retrying automatically can produce duplicate messages.
var ErrDeliveryUncertain = mail.ErrDeliveryUncertain

// ErrRelayUnavailable marks failure to establish a connection to any relay address.
var ErrRelayUnavailable = mail.ErrRelayUnavailable

// TLSMode selects STARTTLS, TLS from connection establishment or unencrypted SMTP.
type TLSMode string

const (
	// TLSRequired requires STARTTLS and refuses an unencrypted submission.
	TLSRequired TLSMode = "required"
	// TLSImplicit starts TLS immediately; callers must select an appropriate port.
	TLSImplicit TLSMode = "implicit"
	// TLSOff explicitly disables transport confidentiality.
	TLSOff TLSMode = "off"
)

type (
	// AuthMode selects GSSAPI, client-certificate, or SASL EXTERNAL authentication.
	AuthMode = mail.AuthMode
	// RootMode selects system, appended, or replacement TLS trust roots.
	RootMode = mail.RootMode
	// CASelector matches a CA certificate or public key by SHA-256 digest.
	CASelector = mail.CASelector
	// CASelectorKind selects certificate or SubjectPublicKeyInfo SHA-256 matching.
	CASelectorKind = mail.CASelectorKind
	// ServerTrust configures TLS roots, CA restrictions, and explicit verification exceptions.
	ServerTrust = mail.ServerTrust
	// AuthenticationResult records TLS and SMTP authentication evidence, not message delivery.
	AuthenticationResult = mail.AuthenticationResult
	// CertificateInfo records certificate metadata and estimated classical key strength.
	CertificateInfo = mail.CertificateInfo
	// ServerVerificationInfo distinguishes issuer trust from acceptance under configured policy exceptions.
	ServerVerificationInfo = mail.ServerVerificationInfo
)

const (
	// AuthGSSAPI uses Kerberos mutual authentication and GSSAPI SASL negotiation.
	AuthGSSAPI = mail.AuthGSSAPI
	// AuthMTLS uses a TLS client certificate without an SMTP AUTH exchange.
	AuthMTLS = mail.AuthMTLS
	// AuthMTLSExternal additionally requires SMTP AUTH EXTERNAL confirmation.
	AuthMTLSExternal = mail.AuthMTLSExternal
	// RootsSystem uses the platform's system roots without custom CA certificates.
	RootsSystem = mail.RootsSystem
	// RootsAppend augments system roots with configured CA certificates.
	RootsAppend = mail.RootsAppend
	// RootsReplace uses only configured CA certificates.
	RootsReplace = mail.RootsReplace
	// CACertificateSHA256 matches the complete DER-encoded CA certificate.
	CACertificateSHA256 = mail.CACertificateSHA256
	// CASPKISHA256 matches the CA certificate's SubjectPublicKeyInfo.
	CASPKISHA256 = mail.CASPKISHA256
)

const (
	defaultHostname       = "localhost"
	defaultSMTPPort       = 25
	minSMTPPort           = 1
	maxSMTPPort           = 65535
	maxLDAPRaceCandidates = 8
	defaultTimeout        = time.Minute
)

// ErrTLSFeatureUnavailable marks trust-policy features unsupported on this platform.
var ErrTLSFeatureUnavailable = mail.ErrTLSFeatureUnavailable

// ParseCASelector parses a 32-byte hexadecimal SHA-256 digest, allowing colons.
// It rejects unknown kinds, invalid encoding and incorrect digest lengths.
func ParseCASelector(kind CASelectorKind, value string) (CASelector, error) {
	return mail.ParseCASelector(kind, value) //nolint:wrapcheck // This public alias preserves the selector parser's error unchanged.
}

// Options is copied by New. AD must have been created with adclient.NewAD.
// The application retains ownership and must keep AD alive until all calls end.
type Options struct {
	AD   *adclient.Client
	Auth AuthMode
	// ClientCertificate is copied; its signer must remain immutable/concurrent-safe.
	ClientCertificate *tls.Certificate
	ServerTrust       ServerTrust
	// Domain is explicit; the library does not discover local host configuration.
	// It must describe the supplied AD client's domain.
	Domain string
	// Realm defaults to the uppercase Domain and must match the acquired identity.
	Realm string
	// Relay defaults to mailgw.<Domain>; Hostname (EHLO) defaults to localhost.
	Relay, Hostname string
	// SPN defaults to smtp/<Relay>.
	SPN string
	// Port defaults to 25; set 465 explicitly for implicit TLS if appropriate.
	Port int
	// TLS defaults to TLSRequired with system certificate/hostname verification.
	TLS TLSMode
	// Timeout defaults to 60 seconds for context-aware operation/network work.
	// LDAP racing cleanup has a separate five-second allowance. Synchronous CPU
	// work and arbitrary blocking writers/signers can extend wall-clock latency.
	Timeout time.Duration
	// Logger receives optional operational metadata, never message or credential
	// contents. Nil disables logging. Logging failures do not change delivery results.
	Logger *slog.Logger
	// LDAPRaceCandidates opts into immediate complete canonical-mail reads
	// across 1-8 DCs. Zero preserves ordinary LDAP selection. Each lookup owns
	// and closes a single-use racing view without changing the AD owner.
	LDAPRaceCandidates int
}

// Message contains a complete RFC 5322 message, not an SMTP DATA stream.
// The caller must not modify Data or Recipients while Send is running.
// No message/header/recipient cap is imposed; service callers must bound input
// size before allocation and admit only a measured number of concurrent calls.
type Message struct {
	Recipients []string
	Data       []byte
	// From overrides both envelope sender and From/Sender headers and skips
	// canonical-mail lookup unless own-recipient fallback needs it.
	// Empty uses canonical AD mail. "<>" preserves
	// original headers and uses the null envelope sender.
	From string
	// ReadRecipients adds To/Cc/Bcc recipients, using the latest Resent block.
	// Blind-recipient headers are removed whether or not this option is enabled.
	ReadRecipients bool
}

// Result describes the selected identity and the confirmed submission outcome.
// Accepted means the relay accepted DATA, not that recipients received mail.
type Result struct {
	Authentication AuthenticationResult
	Accepted       bool
	Identity       kerberos.Identity
	From           string
	Recipients     []string
	// Warnings include TLS-policy/authentication notices before acceptance or
	// alongside failures, and post-acceptance QUIT/security cleanup errors.
	// Check Accepted independently: warnings alone do not prove acceptance.
	Warnings []error
}

// Client is immutable after construction and supports concurrent calls.
// GSSAPI operations borrow independent leases and security contexts;
// certificate modes use DNS without credentials or LDAP. Connections are per call.
// SDK credential/LDAP capacity limits still apply. Client needs no Close:
// only the application closes the shared AD owner.
type Client struct {
	options          Options
	acquire          func(context.Context) (session, error)
	resolver         Resolver
	preparedTrust    Config
	canonicalMu      sync.Mutex
	canonicalFlights map[canonicalKey]*canonicalFlight
}

type canonicalKey struct {
	principal string
	realm     string
}

type canonicalFlight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	mailbox directory.CanonicalMailbox
	err     error
}

type session interface {
	Backend
	identity() (kerberos.Identity, error)
	ticket(context.Context, string) error
	canonical(context.Context, kerberos.Identity) (directory.CanonicalMailbox, error)
	release()
}

type borrowedSession struct {
	ADBackend
	ldapRaceCandidates int
}

func (s *borrowedSession) identity() (kerberos.Identity, error) {
	return s.Lease.Identity() //nolint:wrapcheck // The borrowed-session adapter preserves the SDK identity error.
}

func (s *borrowedSession) ticket(ctx context.Context, spn string) error {
	_, err := s.Lease.ServiceTicket(ctx, spn)
	return err //nolint:wrapcheck // The borrowed-session adapter preserves the SDK ticket error.
}

func (s *borrowedSession) canonical(ctx context.Context, identity kerberos.Identity) (directory.CanonicalMailbox, error) {
	return s.Client.LookupCanonicalMailbox( //nolint:wrapcheck // Preserve canonical lookup and cleanup error identity.
		ctx,
		identity.Principal,
		identity.Realm,
		s.ldapRaceCandidates,
	)
}
func (s *borrowedSession) release() { s.Lease.Release() }

// New validates configuration without network I/O. It borrows AD, never creates
// another AD owner, and never selects different credentials on failure.
func New(o Options) (*Client, error) {
	if o.Auth == "" {
		o.Auth = AuthGSSAPI
	}
	if o.Auth != AuthGSSAPI && (o.Realm != "" || o.SPN != "" || o.LDAPRaceCandidates != 0) {
		return nil, errors.New("mTLS cannot include Kerberos realm/SPN or LDAP options")
	}
	if o.AD == nil {
		return nil, errors.New("AD client is required")
	}
	if _, err := o.AD.DNS(); err != nil {
		return nil, fmt.Errorf("AD client must support AD-aware DNS (use adclient.NewAD): %w", err)
	}
	resolved, err := ResolveTarget(Target{
		Auth:     o.Auth,
		Domain:   o.Domain,
		Realm:    o.Realm,
		Relay:    o.Relay,
		Hostname: o.Hostname,
		SPN:      o.SPN,
	})
	if err != nil {
		return nil, err
	}
	o.Domain, o.Realm, o.Relay, o.Hostname, o.SPN = resolved.Domain, resolved.Realm, resolved.Relay, resolved.Hostname, resolved.SPN
	o, err = normalizeLibraryTransport(o)
	if err != nil {
		return nil, err
	}
	prepared, err := PrepareAuthentication(Config{
		Auth:              o.Auth,
		ClientCertificate: o.ClientCertificate,
		ServerTrust:       o.ServerTrust,
		TLSMode:           string(o.TLS),
		Logger:            o.Logger,
	})
	if err != nil {
		return nil, err
	}
	o.Auth, o.ClientCertificate, o.ServerTrust = prepared.Auth, prepared.ClientCertificate, prepared.ServerTrust
	if o.LDAPRaceCandidates < 0 || o.LDAPRaceCandidates > maxLDAPRaceCandidates {
		return nil, errors.New("LDAPRaceCandidates must be between 0 and 8")
	}
	c := &Client{
		options:       o,
		preparedTrust: prepared,
		resolver:      o.AD,
	}
	if o.Auth == AuthGSSAPI {
		c.acquire = func(ctx context.Context) (session, error) {
			lease, err := o.AD.Credentials().Acquire(ctx)
			if err != nil {
				return nil, err //nolint:wrapcheck // Acquire failures retain their SDK identity for callers and diagnostics.
			}
			return &borrowedSession{
				ADBackend:          ADBackend{Client: o.AD, Lease: lease},
				ldapRaceCandidates: o.LDAPRaceCandidates,
			}, nil
		}
	}
	return c, nil
}

func normalizeLibraryTransport(o Options) (Options, error) {
	if o.Port == 0 {
		o.Port = defaultSMTPPort
	}
	if o.Port < minSMTPPort || o.Port > maxSMTPPort {
		return o, errors.New("SMTP port must be between 1 and 65535")
	}
	if o.TLS == "" {
		o.TLS = TLSRequired
	}
	switch o.TLS {
	case TLSRequired, TLSImplicit, TLSOff:
	default:
		return o, errors.New("TLS mode must be required, implicit, or off")
	}
	if o.Timeout == 0 {
		o.Timeout = defaultTimeout
	}
	if o.Timeout < 0 {
		return o, errors.New("timeout must be positive")
	}
	return o, nil
}

// Send validates the message before authentication. It does not retry SMTP
// submissions. Check ErrDeliveryUncertain before considering any retry.
func (c *Client) Send(ctx context.Context, message Message) (Result, error) {
	return c.send(ctx, message, nil, false)
}

// Test verifies the same AD/SMTP authentication path without reading a message
// or sending MAIL FROM, RCPT TO or DATA. Accepted remains false. Report must be
// non-nil; the library never writes to stdout/stderr. Configure AD observation
// hooks on the application's owner for detailed DNS/LDAP/KDC exchange events;
// this borrowed-client API does not replace the owner's hooks.
func (c *Client) Test(ctx context.Context, report io.Writer) (Result, error) {
	if report == nil {
		return Result{}, errors.New("test report writer is required")
	}
	return c.send(ctx, Message{}, report, true)
}

//nolint:nonamedreturns // Deferred report.Finish must update the returned error; both result fields must remain named together.
func (c *Client) send(ctx context.Context, message Message, output io.Writer, test bool) (result Result, err error) {
	if c == nil || (c.acquire == nil && c.resolver == nil) {
		return result, errors.New("ztmail client must be constructed with New")
	}
	if ctx == nil {
		return result, errors.New("context is required")
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return result, contextErr //nolint:wrapcheck // Preserve the context cancellation/deadline error unchanged.
	}
	ctx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()
	var report *mail.PlainReport
	if test {
		report = c.newOperationReport(output)
		defer report.Finish(&err)
		c.reportTarget(report)
	}
	data, from, err := c.prepareMessage(message, test, &result)
	if err != nil {
		return result, err
	}
	if c.options.Auth != "" && c.options.Auth != AuthGSSAPI {
		data, err = c.prepareCertificateMessage(
			data,
			from,
			test,
			&result,
		)
		if err != nil {
			return result, err
		}
		return c.submit(
			ctx,
			data,
			report,
			test,
			result,
			c.resolver,
		)
	}
	credentials, err := c.acquire(ctx)
	report.Step("Acquire credential lease", err, "borrowed credential lease acquired")
	if err != nil {
		return result, fmt.Errorf("acquire AD credentials: %w", err)
	}
	defer func() {
		done := report.Measure("AD credential cleanup")
		defer done()
		credentials.release()
	}()
	if err = c.authenticateSession(
		ctx,
		credentials,
		report,
		&result,
	); err != nil {
		return result, err
	}
	data, err = c.prepareGSSAPIMessage(
		ctx,
		credentials,
		report,
		&result,
		data,
		from,
		test,
	)
	if err != nil {
		return result, err
	}
	return c.submit(
		ctx,
		data,
		report,
		test,
		result,
		credentials,
	)
}

func (c *Client) newOperationReport(output io.Writer) *mail.PlainReport {
	report := mail.NewPlainReport(output, false)
	report.AuthenticationMethod(c.options.Auth)
	report.Value("Hostname", c.options.Hostname)
	report.Value("AD domain", c.options.Domain)
	report.Value("Target relay", fmt.Sprintf("%s:%d", c.options.Relay, c.options.Port))
	if c.options.Auth == "" || c.options.Auth == AuthGSSAPI {
		report.Value("SPN", c.options.SPN)
	}
	if c.options.TLS == TLSOff {
		report.Value("Transport security", "Disabled; no confidentiality")
	}
	return report
}

func (c *Client) reportTarget(report *mail.PlainReport) {
	targetDetail := fmt.Sprintf(
		"AD domain=%q relay=%q port=%d EHLO=%q TLS=%q auth=%q",
		c.options.Domain,
		c.options.Relay,
		c.options.Port,
		c.options.Hostname,
		c.options.TLS,
		c.options.Auth,
	)
	if c.options.Auth == "" || c.options.Auth == AuthGSSAPI {
		targetDetail += fmt.Sprintf(" realm=%q SPN=%q", c.options.Realm, c.options.SPN)
	}
	report.Line("INFO", "Target configuration", targetDetail)
	report.Line(
		"INFO",
		"Borrowed AD owner",
		"owner and observation hooks remain application-owned; no credential prompting or owner closure",
	)
}

func (c *Client) prepareMessage(message Message, test bool, result *Result) ([]byte, string, error) {
	var data []byte
	var err error
	from := message.From
	if from != "" && from != "<>" {
		from, err = rfc5322.EnvelopeAddress(from, c.options.Domain, false)
		if err != nil {
			return nil, from, fmt.Errorf("sender: %w", err)
		}
	}
	if !test {
		data, result.Recipients, err = rfc5322.PrepareMessageBytes(
			message.Data,
			message.Recipients,
			c.options.Domain,
			message.ReadRecipients,
		)
		if err != nil {
			return data, from, err //nolint:wrapcheck // Preserve the public message-validation error and partial recipient state.
		}
	}
	return data, from, nil
}

func (c *Client) prepareCertificateMessage(data []byte, from string, test bool, result *Result) ([]byte, error) {
	if test {
		return data, nil
	}
	if from == "" {
		return data, errors.New("mTLS submission requires Message.From; no canonical AD mailbox is available")
	}
	if len(result.Recipients) == 0 {
		return data, errors.New("mTLS submission requires explicit or header recipients")
	}
	var err error
	data, result.From, err = rfc5322.ApplySender(data, from, "", c.options.Domain)
	return data, err //nolint:wrapcheck // Preserve sender-validation errors at the public Send boundary.
}

func (c *Client) authenticateSession(
	ctx context.Context,
	credentials session,
	report *mail.PlainReport,
	result *Result,
) error {
	var err error
	result.Identity, err = credentials.identity()
	if err == nil && !strings.EqualFold(result.Identity.Realm, c.options.Realm) {
		err = fmt.Errorf(
			"AD identity realm %q does not match configured realm %q",
			result.Identity.Realm,
			c.options.Realm,
		)
	}
	report.Step("Credential identity", err, fmt.Sprintf("principal=%q realm=%q krb/gssapi source=%q",
		result.Identity.Principal, result.Identity.Realm, result.Identity.Source))
	report.Value("User", result.Identity.Principal)
	report.Value("Cred source", string(result.Identity.Source))
	if err != nil {
		return err
	}
	err = credentials.ticket(ctx, c.options.SPN)
	report.Step("SMTP service ticket", err, fmt.Sprintf("SPN=%q", c.options.SPN))
	if err != nil {
		return fmt.Errorf("SMTP service ticket: %w", err)
	}
	return nil
}

func (c *Client) prepareGSSAPIMessage(
	ctx context.Context,
	credentials session,
	report *mail.PlainReport,
	result *Result,
	data []byte,
	from string,
	test bool,
) ([]byte, error) {
	var err error
	canonical := ""
	if from == "" || (!test && len(result.Recipients) == 0) {
		mailbox, lookupErr := c.readCanonicalMailbox(
			ctx,
			credentials,
			report,
			result.Identity,
			!test && from == "",
		)
		canonical = mailbox.Address
		if lookupErr != nil {
			return data, lookupErr
		}
	}
	if !test {
		result.Recipients, err = rfc5322.RecipientFallback(result.Recipients, canonical, c.options.Domain)
		if err != nil {
			return data, err //nolint:wrapcheck // Preserve recipient-fallback validation errors unchanged.
		}
		data, result.From, err = rfc5322.ApplySender(data, from, canonical, c.options.Domain)
		if err != nil {
			return data, err //nolint:wrapcheck // Preserve sender validation and partial Result.From semantics.
		}
	}
	if test {
		report.Value("Mail (from)", canonical)
	}
	return data, nil
}

func (c *Client) readCanonicalMailbox(
	ctx context.Context,
	credentials session,
	report *mail.PlainReport,
	identity kerberos.Identity,
	requireSender bool,
) (directory.CanonicalMailbox, error) {
	mailbox, err := c.coalescedCanonical(ctx, credentials, identity)
	if err == nil && mailbox.IsComputer {
		report.Line(
			"WARN",
			"Canonical AD mail lookup",
			"host directory account has no canonical mailbox; authenticated host credentials retained",
		)
	} else {
		report.Step("Canonical AD mail lookup", err, fmt.Sprintf("mail=%q", mailbox.Address))
	}
	if err != nil {
		return mailbox, fmt.Errorf("canonical AD mail: %w", err)
	}
	if requireSender && mailbox.IsComputer {
		return mailbox, errors.New("host account has no canonical AD mailbox; specify Message.From")
	}
	return mailbox, nil
}

func (c *Client) coalescedCanonical(
	ctx context.Context,
	credentials session,
	identity kerberos.Identity,
) (directory.CanonicalMailbox, error) {
	key := canonicalKey{principal: identity.Principal, realm: identity.Realm}
	c.canonicalMu.Lock()
	if c.canonicalFlights == nil {
		c.canonicalFlights = make(map[canonicalKey]*canonicalFlight)
	}
	flight, ok := c.canonicalFlights[key]
	if ok {
		flight.waiters++
		c.canonicalMu.Unlock()
	} else {
		timeout := c.options.Timeout
		if timeout <= 0 {
			timeout = defaultTimeout
		}
		flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		flight = &canonicalFlight{
			done:    make(chan struct{}),
			cancel:  cancel,
			waiters: 1,
		}
		c.canonicalFlights[key] = flight
		c.canonicalMu.Unlock()
		go func() {
			defer cancel()
			mailbox, err := credentials.canonical(flightCtx, identity)
			flight.mailbox, flight.err = mailbox, err
			c.canonicalMu.Lock()
			if c.canonicalFlights[key] == flight {
				delete(c.canonicalFlights, key)
			}
			c.canonicalMu.Unlock()
			close(flight.done)
		}()
	}
	select {
	case <-flight.done:
		return flight.mailbox, flight.err
	case <-ctx.Done():
		c.canonicalMu.Lock()
		flight.waiters--
		shouldCancel := flight.waiters == 0
		if shouldCancel && c.canonicalFlights[key] == flight {
			delete(c.canonicalFlights, key)
		}
		c.canonicalMu.Unlock()
		if shouldCancel {
			flight.cancel()
			<-flight.done
		}
		return directory.CanonicalMailbox{}, ctx.Err() //nolint:wrapcheck // Preserve caller cancellation cause.
	}
}

func (c *Client) submit(
	ctx context.Context,
	data []byte,
	report *mail.PlainReport,
	test bool,
	result Result,
	backend Resolver,
) (Result, error) {
	var rep Reporter
	if report != nil {
		rep = report
	}
	err := mail.DeliverPrepared(ctx, Config{
		Relay: c.options.Relay, Hello: c.options.Hostname, SPN: c.options.SPN,
		Port: c.options.Port, TLSMode: string(c.options.TLS), Timeout: c.options.Timeout,
		From: result.From, Test: test, Report: rep,
		Auth: c.options.Auth, ClientCertificate: c.options.ClientCertificate, ServerTrust: c.options.ServerTrust,
		Authentication: func(authentication AuthenticationResult) { result.Authentication = authentication },
		Warning:        func(warning error) { result.Warnings = append(result.Warnings, warning) },
		Logger:         c.options.Logger,
	}.WithPreparedTrust(c.preparedTrust),
		result.Recipients,
		data,
		backend,
		io.Discard,
	)
	result.Accepted = !test && (err == nil || errors.Is(err, mail.ErrAcceptedOutput))
	return result, err //nolint:wrapcheck // Preserve delivery sentinel errors (ErrDeliveryUncertain, ErrRelayUnavailable) unchanged.
}
