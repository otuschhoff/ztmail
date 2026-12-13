package mail

import (
	"io"

	"github.com/otuschhoff/ztmail/internal/rfc5322"
)

const contentTypeHeader = "Content-Type"

// EnvelopeAddress parses one mailbox, qualifying simple local names with domain
// and restoring SMTP quoting. With allowNull, "<>" becomes an empty reverse path.
func EnvelopeAddress(s, domain string, allowNull bool) (string, error) {
	return rfc5322.EnvelopeAddress(s, domain, allowNull) //nolint:wrapcheck // Re-export preserves rfc5322 error identity and wording.
}

// PrepareMessage validates RFC 5322 input, removes blind-recipient headers, and
// returns message bytes and envelope recipients. A solitary dot terminates input
// unless ignoreDots is set; fromHeaders enables recipient extraction from headers.
func PrepareMessage(
	in io.Reader,
	args []string,
	domain string,
	fromHeaders, ignoreDots bool,
) ([]byte, []string, error) {
	return rfc5322.PrepareMessage(in, args, domain, fromHeaders, ignoreDots) //nolint:wrapcheck // Re-export preserves rfc5322 error identity and wording.
}

// PrepareMessageBytes preserves dot lines and returns independently owned message bytes and recipients.
func PrepareMessageBytes(data []byte, args []string, domain string, fromHeaders bool) ([]byte, []string, error) {
	return rfc5322.PrepareMessageBytes(data, args, domain, fromHeaders) //nolint:wrapcheck // Re-export preserves rfc5322 error identity and wording.
}

// PrepareLocalMessage prepares message input for host sendmail, allowing simple
// local aliases while rejecting file, pipe and include recipients.
func PrepareLocalMessage(in io.Reader, args []string, fromHeaders, ignoreDots bool) ([]byte, []string, error) {
	return rfc5322.PrepareLocalMessage(in, args, fromHeaders, ignoreDots) //nolint:wrapcheck // Re-export preserves rfc5322 error identity and wording.
}

// LocalEnvelopeAddress accepts a simple local alias or mailbox for host sendmail,
// rejecting control characters and file, pipe or include targets.
func LocalEnvelopeAddress(s string) (string, error) {
	return rfc5322.LocalEnvelopeAddress(s) //nolint:wrapcheck // Re-export preserves rfc5322 error identity and wording.
}

// RecipientFallback preserves nonempty recipients or selects the canonical AD
// mailbox as the sole recipient. It fails when no canonical fallback is available.
func RecipientFallback(recipients []string, canonical, domain string) ([]string, error) {
	return rfc5322.RecipientFallback(recipients, canonical, domain) //nolint:wrapcheck // Re-export preserves rfc5322 error identity and wording.
}

// ApplySender chooses an explicit or canonical sender and rewrites sender headers.
// Explicit "<>" returns the original message with an empty reverse path.
func ApplySender(message []byte, explicit, canonical, domain string) ([]byte, string, error) {
	return rfc5322.ApplySender(message, explicit, canonical, domain) //nolint:wrapcheck // Re-export preserves rfc5322 error identity and wording.
}

// RewriteSender replaces From and existing Sender fields with a single bare
// mailbox, preserving body bytes and leaving input untouched. Malformed headers
// or a missing header/body separator produce an error.
func RewriteSender(message []byte, sender string) ([]byte, error) {
	return rfc5322.RewriteSender(message, sender) //nolint:wrapcheck // Re-export preserves rfc5322 error identity and wording.
}
