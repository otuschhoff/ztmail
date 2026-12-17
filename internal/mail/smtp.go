package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

var (
	// ErrDeliveryUncertain means acceptance could not be established; retrying may duplicate the message.
	ErrDeliveryUncertain = errors.New("SMTP delivery status uncertain")
	// ErrRelayUnavailable marks failure to establish a connection to any relay address.
	ErrRelayUnavailable = errors.New("SMTP relay unreachable")
)

func warn(o options, log io.Writer, err error) {
	if o.warning != nil {
		o.warning(err)
	} else {
		// TrackOutput retains writer failures for the enclosing operation's output check.
		fmt.Fprintf(log, "Warning: %v\n", err) //nolint:errcheck // Warning-only output is best effort; tracked writers retain the failure.
	}
}

// SecurityContext owns one GSSAPI mutual-authentication and SASL negotiation.
// Its caller must close it after authentication or any intervening failure.
type SecurityContext interface {
	Start() ([]byte, error)
	Step([]byte) ([]byte, bool, error)
	Negotiate([]byte) ([]byte, error)
	Close() error
}

// Resolver supplies relay addresses under the caller's DNS policy.
// Delivery borrows the resolver and does not close its owner.
type Resolver interface {
	LookupHost(context.Context, string) ([]netip.Addr, error)
}

// Backend extends relay resolution with per-submission GSSAPI contexts.
// Certificate authentication only requires Resolver.
type Backend interface {
	Resolver
	NewSecurityContext(context.Context, string, *tls.ConnectionState) (SecurityContext, error)
}

type gssAuth struct {
	security     SecurityContext
	stage        int
	confirmed    bool
	report       *TestReport
	localFailure bool
}

const (
	gssStageMutualAuthentication = 0
	gssStageSASLNegotiation      = 1
	gssStageComplete             = 2
)

// Snapshot cancellation at the failed I/O boundary, not after reporting or cleanup.
func smtpIOCause(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var networkErr net.Error
	if !errors.As(err, &networkErr) && !errors.Is(err, io.EOF) &&
		!errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	if cause := ctx.Err(); cause != nil {
		if errors.Is(err, cause) {
			return err
		}
		return errors.Join(err, cause)
	}
	// The socket deadline can fire before the context's timer is scheduled.
	if networkErr != nil && networkErr.Timeout() {
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return errors.Join(err, context.DeadlineExceeded)
		}
	}
	return err
}

func (a *gssAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	found := false
	for _, mechanism := range server.Auth {
		if strings.EqualFold(mechanism, "GSSAPI") {
			found = true
		}
	}
	if !found {
		a.report.Step("SMTP AUTH mechanism", errors.New("relay does not advertise AUTH GSSAPI"), "")
		return "", nil, errors.New("relay does not advertise AUTH GSSAPI")
	}
	a.report.Step("SMTP AUTH mechanism", nil, "GSSAPI advertised")
	if err := CheckOutput(nil, a.report, false); err != nil {
		a.localFailure = true
		return "", nil, err
	}
	token, err := a.security.Start()
	a.report.Step("GSSAPI initial token", err, "initial security token created (not printed)")
	err = JoinOutput(err, nil, a.report, false)
	a.localFailure = err != nil
	return "GSSAPI", token, err
}

func (a *gssAuth) Next(challenge []byte, more bool) ([]byte, error) {
	if !more {
		if a.stage != gssStageComplete {
			return nil, errors.New("relay completed AUTH before GSSAPI mutual authentication and SASL negotiation")
		}
		a.confirmed = true
		return nil, nil
	}
	switch a.stage {
	case gssStageMutualAuthentication:
		return a.nextMutualToken(challenge)
	case gssStageSASLNegotiation:
		return a.nextSASLToken(challenge)
	default:
		return nil, errors.New("unexpected extra SMTP AUTH challenge")
	}
}

func (a *gssAuth) nextMutualToken(challenge []byte) ([]byte, error) {
	token, done, err := a.security.Step(challenge)
	if err != nil {
		a.localFailure = true
		a.report.Step("GSSAPI mutual authentication", err, "")
		return nil, fmt.Errorf("GSSAPI mutual authentication: %w", err)
	}
	if done {
		a.stage = gssStageSASLNegotiation
		a.report.Step("GSSAPI mutual authentication", nil, "server identity verified")
	}
	if err := CheckOutput(nil, a.report, false); err != nil {
		a.localFailure = true
		return nil, err
	}
	// net/smtp treats nil as end-of-AUTH, not as an empty GSSAPI token.
	if token == nil {
		token = []byte{}
	}
	return token, nil
}

func (a *gssAuth) nextSASLToken(challenge []byte) ([]byte, error) {
	response, err := a.security.Negotiate(challenge)
	if err == nil && len(response) == 0 {
		err = errors.New("empty GSSAPI SASL negotiation response")
	}
	a.report.Step("GSSAPI SASL negotiation", err, "no-layer selection protected by GSSAPI")
	err = JoinOutput(err, nil, a.report, false)
	if err != nil {
		a.localFailure = true
		return nil, fmt.Errorf("AD GSSAPI SASL negotiation: %w", err)
	}
	a.stage = gssStageComplete
	return response, nil
}

func deliver(ctx context.Context, o options, recipients []string, message []byte, backend Resolver, log io.Writer) (err error) {
	o.logger = smtpLogger(o)
	started := time.Now()
	o.logger.DebugContext(ctx, "SMTP operation started")
	log = TrackOutput(log)
	accepted := false
	defer func() {
		err = JoinOutput(err, log, o.report, accepted)
		logSMTPOutcome(ctx, o.logger, started, o.testMode, accepted, err)
	}()
	o.report.AuthenticationMethod(o.auth)
	if o.auth == AuthGSSAPI || o.auth == "" {
		o.report.Value(reportSPN, o.spn)
	}
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	var tlsConfig *tls.Config
	evidence := new(AuthenticationResult)
	evidence.Method = o.auth

	if evidence.Method == "" {
		evidence.Method = AuthGSSAPI
	}
	tlsEstablished := false
	defer func() {
		evidence.TLSEstablished = tlsEstablished
		if !tlsEstablished {
			evidence.ClientCertificatePresented = false
		}
		reportAuthentication(o, *evidence)
	}()
	tlsConfig, evidence, err = deliveryTLS(o, log, evidence)
	if err != nil {
		return err
	}
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr
	}
	if backend == nil {
		return errors.New("relay resolver is required")
	}
	raw, err := dialRelay(ctx, o, backend)
	if err != nil {
		return fmt.Errorf("connect to relay: %w", err)
	}
	var conn smtpConnection
	conn.Conn = raw
	var clientCloseErr, reportedCloseErr error
	defer func() {
		err = finishSMTPConnection(&conn, o, log, accepted, clientCloseErr, reportedCloseErr, err)
	}()
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr
	}
	if deadline, ok := ctx.Deadline(); ok {
		if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
			return fmt.Errorf("set SMTP deadline: %w", deadlineErr)
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	c, err := openSMTPClient(ctx, o, &conn, tlsConfig, evidence, &tlsEstablished, log)
	if err != nil {
		return err
	}
	defer func() {
		done := o.report.Measure(smtpConnectionCleanup)
		defer done()
		clientCloseErr = c.Close()
	}()
	return runSMTPExchange(ctx, c, o, backend, recipients, message, tlsConfig, evidence, log, &tlsEstablished, &accepted, &reportedCloseErr)
}

func deliveryTLS(o options, log io.Writer, evidence *AuthenticationResult) (*tls.Config, *AuthenticationResult, error) {
	if o.tlsMode == tlsOff {
		return nil, evidence, nil
	}
	config, configured, err := authenticationTLS(o, log)
	if err != nil {
		return nil, evidence, fmt.Errorf("SMTP TLS configuration: %w", err)
	}
	return config, configured, nil
}

func runSMTPExchange(ctx context.Context, c *smtp.Client, o options, backend Resolver, recipients []string, message []byte, tlsConfig *tls.Config, evidence *AuthenticationResult, log io.Writer, tlsEstablished, accepted *bool, reportedCloseErr *error) (err error) {
	state, err := prepareSMTPTransport(ctx, c, o, tlsConfig, evidence, log, tlsEstablished)
	if err != nil {
		return err
	}
	if evidence.Method != AuthGSSAPI {
		if authErr := authenticateSMTPCertificate(ctx, c, o, evidence, log); authErr != nil {
			return authErr
		}
		reportAuthentication(o, *evidence)
		return deliverSMTPMessage(ctx, c, o, recipients, message, log, accepted, reportedCloseErr)
	}
	gssBackend, ok := backend.(Backend)
	if !ok {
		return errors.New("GSSAPI authentication requires a security-context backend")
	}
	security, contextErr := gssBackend.NewSecurityContext(ctx, o.spn, state)
	o.report.Step(
		"SMTP GSSAPI security context",
		contextErr,
		fmt.Sprintf("SPN=%q TLS channel binding available=%t", o.spn, state != nil),
	)
	if contextErr != nil {
		return fmt.Errorf("AD SMTP security context: %w", contextErr)
	}
	defer func() {
		err = closeSMTPSecurity(security, o, log, *accepted, err)
	}()
	if authErr := authenticateSMTPGSSAPI(ctx, c, o, security, log); authErr != nil {
		return authErr
	}
	evidence.SMTPAuthConfirmed = true
	reportAuthentication(o, *evidence)
	return deliverSMTPMessage(ctx, c, o, recipients, message, log, accepted, reportedCloseErr)
}

func prepareSMTPTransport(ctx context.Context, c *smtp.Client, o options, tlsConfig *tls.Config, evidence *AuthenticationResult, log io.Writer, tlsEstablished *bool) (*tls.ConnectionState, error) {
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return nil, outputErr
	}
	helloDone := o.report.Measure("SMTP EHLO")
	err := smtpIOCause(ctx, c.Hello(o.hello))
	helloDone()
	o.report.Step("SMTP EHLO", err, fmt.Sprintf("hostname=%q", o.hello))
	if err != nil {
		return nil, fmt.Errorf("SMTP EHLO: %w", err)
	}
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return nil, outputErr
	}
	err = upgradeSMTPTransport(ctx, c, o, tlsConfig, evidence)
	*tlsEstablished = evidence.TLSEstablished
	if err != nil {
		return nil, err
	}
	var state *tls.ConnectionState
	if tlsState, ok := c.TLSConnectionState(); ok {
		*tlsEstablished = tlsState.HandshakeComplete
		evidence.TLSEstablished = *tlsEstablished
		state = &tlsState
		o.report.TLS(tlsState)
	}
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return nil, outputErr
	}
	return state, nil
}

func finishSMTPConnection(conn *smtpConnection, o options, log io.Writer, accepted bool, clientCloseErr, reportedCloseErr, err error) error {
	done := o.report.Measure(smtpConnectionCleanup)
	defer done()
	closeErr := smtpCloseErrors(clientCloseErr, conn.Close())
	if closeErr == nil || errors.Is(reportedCloseErr, closeErr) {
		return err
	}
	o.report.Step(smtpConnectionCleanup, closeErr, "")
	if !accepted {
		if !errors.Is(err, closeErr) {
			err = errors.Join(err, closeErr)
		}
		return err
	}
	warn(o, log, fmt.Errorf("message accepted, but SMTP connection cleanup failed: %w", closeErr))
	if CheckOutput(log, o.report, true) != nil {
		err = errors.Join(err, closeErr)
	}
	return err
}

func openSMTPClient(ctx context.Context, o options, conn *smtpConnection, tlsConfig *tls.Config, evidence *AuthenticationResult, tlsEstablished *bool, log io.Writer) (*smtp.Client, error) {
	var transport net.Conn = conn
	if o.tlsMode == tlsImplicit {
		secure := tls.Client(conn, tlsConfig)
		tlsDone := o.report.Measure("SMTP implicit TLS")
		// The connection deadline and cancellation closer interrupt TLS while
		// retaining its I/O error (HandshakeContext can replace it with ctx.Err).
		err := smtpIOCause(ctx, secure.Handshake())
		tlsDone()
		if err != nil {
			o.report.Step("Implicit TLS", err, "")
			return nil, fmt.Errorf("TLS handshake: %w", err)
		}
		o.report.Step("Implicit TLS", nil, "server TLS policy passed; TLS established")
		*tlsEstablished = true
		evidence.TLSEstablished = true
		transport = secure
	}
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return nil, outputErr
	}
	greetingDone := o.report.Measure("SMTP greeting")
	c, err := smtp.NewClient(transport, o.relay)
	err = smtpIOCause(ctx, err)
	greetingDone()
	o.report.Step("SMTP greeting", err, "relay greeting received")
	if err != nil {
		return nil, fmt.Errorf("SMTP greeting: %w", err)
	}
	return c, nil
}

func deliverSMTPMessage(ctx context.Context, c *smtp.Client, o options, recipients []string, message []byte, log io.Writer, accepted *bool, reportedCloseErr *error) error {
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr
	}
	if o.testMode {
		quitDone := o.report.Measure("SMTP QUIT")
		err := smtpIOCause(ctx, c.Quit())
		quitDone()
		o.report.Step("SMTP QUIT", err, "disconnected without MAIL FROM, RCPT TO or DATA")
		if err != nil {
			return fmt.Errorf("SMTP test QUIT: %w", err)
		}
		return nil
	}
	if o.testMail {
		var err error
		message, err = o.report.TestMessage(o.from, recipients)
		if err != nil {
			return fmt.Errorf("build testmail: %w", err)
		}
	}
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr
	}
	if err := sendSMTPData(ctx, c, o.from, recipients, message); err != nil {
		return err
	}
	*accepted = true
	if o.logger != nil {
		o.logger.DebugContext(ctx, "SMTP DATA accepted")
	}
	if o.testMail {
		o.report.Value("Testmail delivery", "Accepted by relay (not mailbox delivery proof)")
		o.report.Step("SMTP DATA", nil, "testmail accepted by relay")
	}
	return quitAcceptedSMTP(ctx, c, o, log, reportedCloseErr)
}

func quitAcceptedSMTP(ctx context.Context, c *smtp.Client, o options, log io.Writer, reportedCloseErr *error) error {
	// A QUIT failure after a positive DATA reply must not cause the caller to resend.
	quitDone := o.report.Measure("SMTP QUIT")
	quitErr := smtpIOCause(ctx, c.Quit())
	quitDone()
	if err := quitErr; err != nil {
		warn(o, log, fmt.Errorf("message accepted, but SMTP QUIT failed: %w", err))
		*reportedCloseErr = err
		if o.testMail {
			o.report.Line("WARN", "SMTP QUIT", "testmail accepted, but disconnect failed: "+err.Error())
		}
		if CheckOutput(log, o.report, true) != nil {
			return err
		}
	} else if o.testMail {
		o.report.Step("SMTP QUIT", nil, "testmail accepted; disconnected")
	}
	return nil
}

func upgradeSMTPTransport(
	ctx context.Context,
	c *smtp.Client,
	o options,
	config *tls.Config,
	evidence *AuthenticationResult,
) error {
	switch o.tlsMode {
	case tlsRequired:
		if ok, _ := c.Extension("STARTTLS"); !ok {
			o.report.Step("SMTP STARTTLS", errors.New("relay does not offer STARTTLS"), "")
			return errors.New("relay does not offer STARTTLS; refusing an unencrypted submission")
		}
		tlsDone := o.report.Measure("SMTP STARTTLS")
		err := smtpIOCause(ctx, c.StartTLS(config))
		if state, ok := c.TLSConnectionState(); ok && state.HandshakeComplete {
			evidence.TLSEstablished = true
		}
		tlsDone()
		o.report.Step("SMTP STARTTLS", err, "server TLS policy passed; TLS and post-TLS EHLO completed")
		if err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
	case tlsOff:
		o.report.Line("SKIP", "TLS", "explicitly disabled; no confidentiality")
	}
	return nil
}

func closeSMTPSecurity(security SecurityContext, o options, log io.Writer, accepted bool, err error) error {
	done := o.report.Measure("GSSAPI cleanup")
	defer done()
	closeErr := security.Close()
	if closeErr == nil {
		o.report.Step("GSSAPI cleanup", nil, "security context closed")
		return err
	}
	o.report.Step("GSSAPI cleanup", closeErr, "")
	if !accepted {
		return errors.Join(err, closeErr)
	}
	warn(o, log, fmt.Errorf("message accepted, but security context cleanup failed: %w", closeErr))
	if CheckOutput(log, o.report, true) != nil {
		return errors.Join(err, closeErr)
	}
	return err
}

func authenticateSMTPGSSAPI(
	ctx context.Context,
	c *smtp.Client,
	o options,
	security SecurityContext,
	log io.Writer,
) error {
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr
	}
	auth := &gssAuth{security: security, report: o.report}
	authDone := o.report.Measure("SMTP GSSAPI authentication")
	err := c.Auth(auth)
	// Token providers can return EOF or timeout errors unrelated to SMTP I/O.
	if !auth.localFailure {
		err = smtpIOCause(ctx, err)
	}
	authDone()
	if provider, ok := security.(kerberos.TicketMetadataProvider); ok {
		o.report.KerberosTicket(provider.TicketMetadata())
	} else {
		var ticket kerberos.Ticket
		o.report.KerberosTicket(ticket.Metadata())
	}
	if err == nil && !auth.confirmed {
		err = errors.New("relay did not confirm SMTP authentication")
	}
	o.report.Step("SMTP AUTH GSSAPI", err, "relay accepted authentication")
	if err != nil {
		return fmt.Errorf("SMTP AUTH GSSAPI: %w", err)
	}
	return nil
}

func authenticateSMTPCertificate(
	ctx context.Context,
	c *smtp.Client,
	o options,
	evidence *AuthenticationResult,
	log io.Writer,
) error {
	if !evidence.TLSEstablished || !evidence.ClientCertificateRequested || !evidence.ClientCertificatePresented {
		return errors.New("mTLS requires a completed TLS handshake and a requested/presented client certificate")
	}
	o.report.Step("TLS client certificate presentation", nil,
		"requested client certificate presented; relay policy is not independently observable")
	if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr
	}
	if evidence.Method == AuthMTLSExternal {
		done := o.report.Measure("SMTP EXTERNAL authentication")
		err := smtpIOCause(ctx, externalAuthentication(c))
		done()
		o.report.Step("SMTP AUTH EXTERNAL", err, "relay confirmed certificate-backed SMTP authentication")
		if err != nil {
			return fmt.Errorf("SMTP AUTH EXTERNAL: %w", err)
		}
		evidence.SMTPAuthConfirmed = true
	} else {
		authenticationWarning(o, log, "Certificate-only TLS authentication",
			"client certificate presented; relay authorization not independently confirmed")
	}
	return nil
}

func sendSMTPData(ctx context.Context, c *smtp.Client, from string, recipients []string, message []byte) error {
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", smtpIOCause(ctx, err))
	}
	for _, recipient := range recipients {
		if err := c.Rcpt(recipient); err != nil {
			return fmt.Errorf(
				"SMTP RCPT TO %s (message not sent to any recipient): %w",
				recipient,
				smtpIOCause(ctx, err),
			)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", smtpIOCause(ctx, err))
	}
	if _, err := w.Write(message); err != nil {
		return fmt.Errorf("write message: %w: %w", ErrDeliveryUncertain, smtpIOCause(ctx, err))
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf(
			"relay did not confirm message acceptance: %w: %w",
			ErrDeliveryUncertain,
			smtpIOCause(ctx, err),
		)
	}
	return nil
}

func tlsTransportSummary(state tls.ConnectionState, now time.Time) string {
	strength, _ := overallTLSStrength(state)
	return formatTLSTransportSummary(state, now, strength)
}

func formatTLSTransportSummary(state tls.ConnectionState, now time.Time, strength int) string {
	cn, expiry := "CN unavailable", "expiry unavailable"
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		if cert.Subject.CommonName != "" {
			cn = "CN=" + cert.Subject.CommonName
		}
		expiry = certificateLifetime(cert.NotAfter, now)
	}
	rating := "strength unavailable"
	if strength > 0 {
		rating = fmt.Sprintf("~%dbit", strength)
	}
	version := strings.ReplaceAll(tls.VersionName(state.Version), "TLS ", "TLS")
	if state.Version == 0 {
		version = "TLS unavailable"
	}
	return "OK (" + cn + "; " + expiry + "; " + version + " " + rating + ")"
}

func certificateLifetime(notAfter, now time.Time) string {
	remaining := notAfter.Sub(now)
	if remaining <= 0 {
		return "expired"
	}
	const day = 24 * time.Hour
	for _, unit := range [...]struct {
		duration time.Duration
		name     string
	}{{day, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		if remaining >= unit.duration {
			count := int64(remaining / unit.duration)
			name := unit.name
			if count != 1 {
				name += "s"
			}
			return fmt.Sprintf("+%d %s", count, name)
		}
	}
	return "+<1 minute"
}

const relayFallbackAttemptLimit = 750 * time.Millisecond

func dialRelay(ctx context.Context, o options, backend Resolver) (net.Conn, error) {
	dial := o.dial
	if dial == nil {
		var dialer net.Dialer
		dial = dialer.DialContext
	}
	return dialRelayWithDialer(ctx, o, backend, dial)
}

func dialRelayWithDialer(ctx context.Context, o options, backend Resolver, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if outputErr := CheckOutput(nil, o.report, false); outputErr != nil {
		return nil, outputErr
	}
	dnsDone := o.report.Measure("DNS relay lookup")
	addresses, err := backend.LookupHost(ctx, o.relay)
	dnsDone()
	logRelayLookup(ctx, o.logger, len(addresses), err)
	if err != nil {
		o.report.Step("Relay DNS lookup", err, "")
		return nil, fmt.Errorf("AD DNS relay lookup: %w: %w", ErrRelayUnavailable, err)
	}
	if len(addresses) == 0 {
		err := errors.New("AD DNS relay lookup returned no addresses")
		o.report.Step("Relay DNS lookup", err, "")
		return nil, fmt.Errorf("%w: %w", ErrRelayUnavailable, err)
	}
	o.report.Step("Relay DNS lookup", nil, fmt.Sprintf("host=%q addresses=%v", o.relay, addresses))
	if outputErr := CheckOutput(nil, o.report, false); outputErr != nil {
		return nil, outputErr
	}
	var failures []error
	tcpDone := o.report.Measure("SMTP TCP connection")
	defer tcpDone()
	for i, address := range addresses {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		conn, terminal, attemptErr := dialRelayAttempt(ctx, o, address, len(addresses)-i, dial, failures)
		if terminal || attemptErr == nil {
			return conn, attemptErr
		}
		failures = append(failures, attemptErr)
		if ctxErr := ctx.Err(); ctxErr != nil {
			if !errors.Is(attemptErr, ctxErr) {
				failures = append(failures, ctxErr)
			}
			break
		}
	}
	return nil, fmt.Errorf("%w: %w", ErrRelayUnavailable, errors.Join(failures...))
}

func dialRelayAttempt(ctx context.Context, o options, address netip.Addr, remaining int, dial func(context.Context, string, string) (net.Conn, error), failures []error) (net.Conn, bool, error) {
	if !address.IsValid() || address.IsUnspecified() || address.IsMulticast() {
		err := errors.New("AD DNS relay lookup returned an invalid unicast IP")
		o.report.Step("Relay address validation", err, "")
		return nil, true, err
	}
	work, cancel := relayAttemptContext(ctx, remaining)
	conn, err := dial(work, "tcp", net.JoinHostPort(address.String(), strconv.Itoa(o.port)))
	cancel()
	if o.logger != nil {
		o.logger.DebugContext(ctx, "relay connection attempt finished",
			slog.Bool("ipv6", address.Is6()),
			slog.Bool("success", err == nil),
		)
	}
	if err == nil {
		o.report.Step(
			"SMTP TCP connection",
			nil,
			fmt.Sprintf("target=%q peer=%q", o.relay, conn.RemoteAddr().String()),
		)
	} else {
		o.report.Step("SMTP TCP connection", err, "")
	}
	if outputErr := CheckOutput(nil, o.report, false); outputErr != nil {
		var closeErr error
		if conn != nil {
			if cErr := conn.Close(); cErr != nil {
				closeErr = fmt.Errorf("close rejected relay connection: %w", cErr)
			}
		}
		return nil, true, errors.Join(outputErr, err, errors.Join(failures...), closeErr)
	}
	return conn, false, err
}

func relayAttemptContext(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	limit := relayFallbackAttemptLimit
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		share := time.Until(deadline) / time.Duration(remaining)
		if share <= 0 {
			return context.WithTimeout(ctx, 0)
		}
		if remaining == 1 {
			limit = share
		} else {
			limit = min(limit, share)
		}
	}
	// Only earlier candidates are capped; the last/single address keeps the remaining budget.
	if hasDeadline || remaining > 1 {
		return context.WithTimeout(ctx, limit)
	}
	return ctx, func() {}
}

var _ smtp.Auth = (*gssAuth)(nil)
