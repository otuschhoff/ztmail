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
	// Reporter receives diagnostic events, timings, and authentication evidence.
	Reporter = mail.Reporter
	// OutputWriter retains the first output write failure, including short writes.
	OutputWriter = mail.OutputWriter
)

var (
	// ErrOutputFailed marks failure to write required status or report output.
	ErrOutputFailed = mail.ErrOutputFailed
	// ErrAcceptedOutput means a message was accepted but required output failed; do not retry.
	ErrAcceptedOutput = mail.ErrAcceptedOutput
)

// TrackOutput reuses an existing OutputWriter or wraps writer to retain write failures.
func TrackOutput(writer io.Writer) *OutputWriter {
	return mail.TrackOutput(writer)
}

// CheckOutput checks retained write failures on writer and report.
func CheckOutput(writer io.Writer, report Reporter, accepted bool) error {
	return mail.CheckOutput(writer, report, accepted) //nolint:wrapcheck // Preserve ErrOutputFailed and ErrAcceptedOutput classification unchanged.
}

// JoinOutput adds missing retained output failures and classification to err.
func JoinOutput(err error, writer io.Writer, report Reporter, accepted bool) error {
	return mail.JoinOutput(err, writer, report, accepted) //nolint:wrapcheck // Preserve ErrOutputFailed and ErrAcceptedOutput classification unchanged.
}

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
