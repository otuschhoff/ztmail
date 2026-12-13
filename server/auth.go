package server

import (
	"context"
	"crypto/tls"
	"net/netip"

	"github.com/otuschhoff/adbind/ad/adtls"
)

// AuthMethod identifies how an SMTP client authenticated to [Server].
type AuthMethod string

const (
	// AuthMTLS indicates authentication via a verified TLS client certificate.
	AuthMTLS AuthMethod = "mtls"
	// AuthMTLSExternal indicates mTLS confirmed via SMTP AUTH EXTERNAL.
	AuthMTLSExternal AuthMethod = "mtls-external"
	// AuthGSSAPI indicates Kerberos mutual authentication via SMTP AUTH GSSAPI.
	AuthGSSAPI AuthMethod = "gssapi"
	// AuthIPAllowlist indicates authorization via an explicit peer IP/CIDR rule.
	AuthIPAllowlist AuthMethod = "ip-allowlist"
)

// Identity records the verified authentication evidence for an SMTP session.
type Identity struct {
	Method      AuthMethod
	Principal   string
	Realm       string
	PeerAddr    netip.AddrPort
	TLS         *tls.ConnectionState
	ClientCert  *adtls.CertificateInfo
	MatchedRule string
}

// Authenticated reports whether id represents a completed authentication.
func (id Identity) Authenticated() bool {
	return id.Method != ""
}

// AuthPolicy configures the fail-closed authentication and authorization rules
// enforced by [Server]. At least one of MTLS, GSSAPI, or IPAllowlist must be
// configured.
type AuthPolicy struct {
	// MTLS enables TLS client-certificate authentication (and optional AUTH EXTERNAL).
	MTLS *MTLSConfig
	// GSSAPI enables Kerberos SMTP AUTH GSSAPI authentication.
	GSSAPI *GSSAPIConfig
	// IPAllowlist authorizes specific peer IP/CIDR ranges.
	IPAllowlist []IPRule
	// AllowGSSAPIWithoutTLS allows AUTH GSSAPI before TLS when true.
	// By default (false), AUTH GSSAPI is only advertised and accepted over TLS.
	AllowGSSAPIWithoutTLS bool
	// AuthorizeSender optionally restricts allowed MAIL FROM addresses for an
	// authenticated Identity. Returning a non-nil error rejects MAIL FROM (550).
	AuthorizeSender func(ctx context.Context, id Identity, mailFrom string) error
	// AuthorizeRecipient optionally restricts allowed RCPT TO addresses for an
	// authenticated Identity. Returning a non-nil error rejects RCPT TO (550).
	AuthorizeRecipient func(ctx context.Context, id Identity, rcptTo string) error
}
