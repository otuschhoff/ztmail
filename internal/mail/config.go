package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
)

const (
	tlsRequired        = "required"
	tlsImplicit        = "implicit"
	tlsOff             = "off"
	defaultDeliverTime = time.Minute
)

// Config selects relay, authentication, TLS trust and diagnostic behavior for
// one submission or no-email probe. PrepareAuthentication copies certificate
// metadata and trust input; its signing key remains borrowed.
type Config struct {
	Relay, Hello, SPN, From, TLSMode string
	Port                             int
	Timeout                          time.Duration
	Test                             bool
	TestMail                         bool
	Report                           *TestReport
	Warning                          func(error)
	Logger                           *slog.Logger
	Auth                             AuthMode
	ClientCertificate                *tls.Certificate
	ServerTrust                      ServerTrust
	Authentication                   func(AuthenticationResult)
	preparedTrust                    *adtls.PreparedTrust
}

// WithPreparedTrust reuses owned CA parsing, never verification or signer decisions.
// PrepareAuthentication still validates the current public trust input on every call.
func (c Config) WithPreparedTrust(source Config) Config {
	c.preparedTrust = source.preparedTrust
	return c
}

type options struct {
	relay, hello, spn, from, tlsMode string
	port                             int
	timeout                          time.Duration
	testMode                         bool
	testMail                         bool
	report                           *TestReport
	warning                          func(error)
	logger                           *slog.Logger
	auth                             AuthMode
	clientCertificate                *tls.Certificate
	serverTrust                      ServerTrust
	authentication                   func(AuthenticationResult)
	preparedTrust                    *adtls.PreparedTrust
	dial                             func(context.Context, string, string) (net.Conn, error)
}

// Deliver submits a message once or runs the configured no-email probe.
// The caller retains backend ownership. ErrDeliveryUncertain and ErrAcceptedOutput
// must not trigger an automatic retry because the message may already be accepted.
func Deliver(
	ctx context.Context,
	c Config,
	recipients []string,
	message []byte,
	backend Resolver,
	log io.Writer,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if c.Timeout < 0 {
		return errors.New("timeout must be positive")
	}
	if c.Timeout == 0 {
		c.Timeout = defaultDeliverTime
	}
	if c.TestMail && (c.Test || c.Report == nil) {
		return errors.New("testmail requires a report and cannot be combined with no-email test mode")
	}
	var err error
	c, err = PrepareAuthentication(c)
	if err != nil {
		return err
	}
	return deliverConfig(ctx, c, recipients, message, backend, log)
}

// DeliverPrepared submits a message using a Config whose authentication and
// trust settings were already validated and defensively copied by
// [PrepareAuthentication] (for example, by client.New).
func DeliverPrepared(
	ctx context.Context,
	c Config,
	recipients []string,
	message []byte,
	backend Resolver,
	log io.Writer,
) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if c.Timeout < 0 {
		return errors.New("timeout must be positive")
	}
	if c.Timeout == 0 {
		c.Timeout = defaultDeliverTime
	}
	if c.TestMail && (c.Test || c.Report == nil) {
		return errors.New("testmail requires a report and cannot be combined with no-email test mode")
	}
	return deliverConfig(ctx, c, recipients, message, backend, log)
}

func deliverConfig(
	ctx context.Context,
	c Config,
	recipients []string,
	message []byte,
	backend Resolver,
	log io.Writer,
) error {
	return deliver(ctx, options{
		relay: c.Relay, hello: c.Hello, spn: c.SPN, from: c.From,
		tlsMode: c.TLSMode, port: c.Port, timeout: c.Timeout, testMode: c.Test, testMail: c.TestMail,
		report: c.Report, warning: c.Warning, logger: c.Logger,
		auth: c.Auth, clientCertificate: c.ClientCertificate, serverTrust: c.ServerTrust, authentication: c.Authentication,
		preparedTrust: c.preparedTrust, dial: nil,
	},
		recipients, message, backend, log)
}
