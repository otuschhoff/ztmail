package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/netip"

	"github.com/otuschhoff/ztmail/client"
	"github.com/otuschhoff/ztmail/cmd/ztmail/internal/report"
	"github.com/otuschhoff/ztmail/rfc5322"
)

type (
	securityContext   = client.SecurityContext
	submissionBackend = client.Resolver
	testReport        = report.TestReport
)

var (
	newTestReport  = report.NewTestReport   //nolint:gochecknoglobals // Tests inject output setup failures before external work.
	prepareMessage = rfc5322.PrepareMessage //nolint:gochecknoglobals // Tests inject blocked input and cancellation.
)

func reportAcceptedCleanup(log io.Writer, rep *testReport, warning string, cause error) error {
	log = client.TrackOutput(log)
	if _, writeErr := fmt.Fprintf(log, "Warning: message accepted, but %s cleanup failed: %v\n", warning, cause); writeErr != nil {
		return client.JoinOutput(cause, log, rep, true) //nolint:wrapcheck // Preserve accepted-output classification and both cleanup/output causes.
	}
	if outputErr := client.CheckOutput(log, rep, true); outputErr != nil {
		return client.JoinOutput(cause, log, rep, true) //nolint:wrapcheck // Preserve accepted-output classification and cleanup/output causes after acceptance.
	}
	return nil
}

func (s *adSession) LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	addresses, err := s.client.LookupHost(ctx, host)
	if err != nil {
		s.diagnoseDNS(ctx, err)
	}
	return addresses, err //nolint:wrapcheck // Resolver adapter retains the DNS receipt and original error used by failure diagnostics.
}

//nolint:ireturn // Implements client.Backend's owned security-context contract.
func (s *adSession) NewSecurityContext(
	ctx context.Context,
	spn string,
	state *tls.ConnectionState,
) (securityContext, error) {
	return (&client.ADBackend{Client: s.client, Lease: s.lease}).NewSecurityContext(ctx, spn, state) //nolint:wrapcheck // Backend interface adapter retains the SDK authentication error and diagnostics.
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
	return client.Deliver(ctx, client.Config{
		Relay: o.relay, Hello: o.hello, SPN: o.spn, From: o.from,
		TLSMode: o.tlsMode, Port: o.port, Timeout: o.timeout, Test: o.testMode, TestMail: o.testMail, Report: o.report,
		Auth: client.AuthMode(o.authMethod), ClientCertificate: o.clientCertificate, ServerTrust: o.tlsTrust,
		Warning:        nil,
		Logger:         o.logger,
		Authentication: nil,
	}.WithPreparedTrust(o.preparedTrust),
		recipients, message, backend, log)
}
