package client

import (
	"context"
	"io"

	"github.com/otuschhoff/ztmail/internal/mail"
)

type (
	// Config describes one low-level SMTP submission or verification probe.
	Config = mail.Config
	// Resolver supplies relay addresses under the caller's DNS policy.
	Resolver = mail.Resolver
	// Backend extends Resolver with per-submission GSSAPI security contexts.
	Backend = mail.Backend
	// SecurityContext owns one GSSAPI mutual-authentication and SASL negotiation.
	SecurityContext = mail.SecurityContext
	// ADBackend borrows an AD client for DNS and a credential lease for GSSAPI.
	ADBackend = mail.ADBackend
)

// PrepareAuthentication validates authentication and TLS trust settings and
// returns a defensively copied Config with compiled server trust material.
func PrepareAuthentication(c Config) (Config, error) {
	return mail.PrepareAuthentication(c) //nolint:wrapcheck // Preserve authentication validation diagnostics at the client package boundary.
}

// Deliver submits a message once or runs the configured no-email probe using
// the supplied Config and Resolver/Backend.
func Deliver(
	ctx context.Context,
	c Config,
	recipients []string,
	message []byte,
	backend Resolver,
	log io.Writer,
) error {
	return mail.Deliver(ctx, c, recipients, message, backend, log) //nolint:wrapcheck // Preserve delivery sentinel errors (ErrDeliveryUncertain, ErrRelayUnavailable) unchanged.
}
