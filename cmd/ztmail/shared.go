package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/netip"

	"github.com/otuschhoff/ztmail/internal/mail"
)

type (
	securityContext   = mail.SecurityContext
	submissionBackend = mail.Resolver
	testReport        = mail.TestReport
)

var (
	newTestReport  = mail.NewTestReport  //nolint:gochecknoglobals // Tests inject output setup failures before external work.
	prepareMessage = mail.PrepareMessage //nolint:gochecknoglobals // Tests inject blocked input and cancellation.
)

func reportAcceptedCleanup(log io.Writer, report *testReport, warning string, cause error) error {
	log = mail.TrackOutput(log)
	if _, writeErr := fmt.Fprintf(log, "Warning: message accepted, but %s cleanup failed: %v\n", warning, cause); writeErr != nil {
		return mail.JoinOutput(cause, log, report, true) //nolint:wrapcheck // Preserve accepted-output classification and both cleanup/output causes.
	}
	if outputErr := mail.CheckOutput(log, report, true); outputErr != nil {
		return mail.JoinOutput(cause, log, report, true) //nolint:wrapcheck // Preserve accepted-output classification and cleanup/output causes after acceptance.
	}
	return nil
}

func (s *adSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	addresses, err := (&mail.ADBackend{Client: s.client, Lease: s.lease}).Resolve(ctx, host)
	if err != nil {
		s.diagnoseDNS(ctx, err)
	}
	return addresses, err //nolint:wrapcheck // Resolver adapter retains the DNS receipt and original error used by failure diagnostics.
}

//nolint:ireturn // Implements mail.Backend's owned security-context contract.
func (s *adSession) NewSecurityContext(
	ctx context.Context,
	spn string,
	state *tls.ConnectionState,
) (securityContext, error) {
	return (&mail.ADBackend{Client: s.client, Lease: s.lease}).NewSecurityContext(ctx, spn, state) //nolint:wrapcheck // Backend interface adapter retains the SDK authentication error and diagnostics.
}

func deliver(
	ctx context.Context,
	o operationOptions,
	recipients []string,
	message []byte,
	backend submissionBackend,
	log io.Writer,
) error {
	//nolint:wrapcheck // This adapter preserves delivery classification and diagnostic text.
	return mail.Deliver(ctx, mail.Config{
		Relay: o.relay, Hello: o.hello, SPN: o.spn, From: o.from,
		TLSMode: o.tlsMode, Port: o.port, Timeout: o.timeout, Test: o.testMode, TestMail: o.testMail, Report: o.report,
		Auth: mail.AuthMode(o.authMethod), ClientCertificate: o.clientCertificate, ServerTrust: o.tlsTrust,
		Warning:        nil,
		Logger:         o.logger,
		Authentication: nil,
	}.WithPreparedTrust(o.preparedTrust),
		recipients, message, backend, log)
}
