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
	newTestReport   = mail.NewTestReport
	prepareMessage  = mail.PrepareMessage
	applySender     = mail.ApplySender
	envelopeAddress = mail.EnvelopeAddress
	canonicalMail   = mail.CanonicalMail
	dnsName         = mail.DNSName
)

func reportAcceptedCleanup(log io.Writer, report *testReport, warning string, cause error) error {
	log = mail.TrackOutput(log)
	fmt.Fprintf(log, "Warning: message accepted, but %s cleanup failed: %v\n", warning, cause)
	if outputErr := mail.CheckOutput(log, report, true); outputErr != nil {
		return mail.JoinOutput(cause, log, report, true)
	}
	return nil
}

func (s *adSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	addresses, err := (&mail.ADBackend{Client: s.client, Lease: s.lease}).Resolve(ctx, host)
	if err != nil {
		s.diagnoseDNS(ctx, err)
	}
	return addresses, err
}

func (s *adSession) NewSecurityContext(
	ctx context.Context,
	spn string,
	state *tls.ConnectionState,
) (securityContext, error) {
	return (&mail.ADBackend{Client: s.client, Lease: s.lease}).NewSecurityContext(ctx, spn, state)
}

func deliver(
	ctx context.Context,
	o operationOptions,
	recipients []string,
	message []byte,
	backend submissionBackend,
	log io.Writer,
) error {
	return mail.Deliver(ctx, mail.Config{
		Relay: o.relay, Hello: o.hello, SPN: o.spn, From: o.from,
		TLSMode: o.tlsMode, Port: o.port, Timeout: o.timeout, Test: o.testMode, TestMail: o.testMail, Report: o.report,
		Auth: mail.AuthMode(o.authMethod), ClientCertificate: o.clientCertificate, ServerTrust: o.tlsTrust,
		Warning:        nil,
		Authentication: nil,
	}.WithPreparedTrust(o.preparedTrust),
		recipients, message, backend, log)
}
