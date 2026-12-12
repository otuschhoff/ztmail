package mail

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/otuschhoff/adbind/ad/adtls"
)

// AuthMode selects Kerberos, TLS-only client-certificate or SASL EXTERNAL authentication.
type AuthMode string

const (
	// AuthGSSAPI uses Kerberos mutual authentication and GSSAPI SASL negotiation.
	AuthGSSAPI AuthMode = "gssapi"
	// AuthMTLS uses a TLS client certificate without an SMTP AUTH exchange.
	AuthMTLS AuthMode = "mtls"
	// AuthMTLSExternal additionally requires SMTP AUTH EXTERNAL confirmation.
	AuthMTLSExternal AuthMode = "mtls-external"
)

// RootMode selects which root certificates participate in server verification.
type RootMode = adtls.RootMode

const (
	// RootsSystem uses the platform's system roots without custom CA certificates.
	RootsSystem = adtls.RootsSystem
	// RootsAppend augments system roots with configured CA certificates.
	RootsAppend = adtls.RootsAppend
	// RootsReplace uses only configured CA certificates.
	RootsReplace = adtls.RootsReplace
)

// CASelectorKind selects complete-certificate or public-key SHA-256 matching.
type CASelectorKind = adtls.CASelectorKind

const (
	// CACertificateSHA256 matches the complete DER-encoded CA certificate.
	CACertificateSHA256 = adtls.CACertificateSHA256
	// CASPKISHA256 matches the CA certificate's SubjectPublicKeyInfo.
	CASPKISHA256 = adtls.CASPKISHA256
)

// CASelector identifies a CA by a certificate or public-key SHA-256 digest.
type CASelector = adtls.CASelector

// ServerTrust configures root sources, CA allow/deny restrictions and explicit
// verification exceptions. Deny rules and normal hostname checks remain enforced.
type ServerTrust = adtls.ServerTrust

// ErrTLSFeatureUnavailable marks a trust-policy feature unsupported by the
// current platform, such as expiry grace with native system/append roots.
var ErrTLSFeatureUnavailable = adtls.ErrFeatureUnavailable

// ParseCASelector parses a 32-byte hexadecimal SHA-256 digest, allowing colons.
// Unknown selector kinds and invalid digest lengths or encoding are rejected.
func ParseCASelector(kind CASelectorKind, value string) (CASelector, error) {
	if kind != CACertificateSHA256 && kind != CASPKISHA256 {
		return CASelector{}, errors.New("invalid CA selector kind")
	}
	parsed, err := adtls.ParseCASelector(string(kind) + ":" + value)
	if err != nil {
		return CASelector{}, fmt.Errorf("CA selector requires a 32-byte SHA-256 digest in hexadecimal: %w", err)
	}
	return parsed, nil
}

func cloneServerTrust(o ServerTrust) (ServerTrust, error) {
	trust, _, err := prepareServerTrust(o, nil)
	return trust, err
}

func normalizeServerTrustMode(o ServerTrust) ServerTrust {
	if o.Mode == "" {
		o.Mode = RootsSystem
		if len(o.Certificates) > 0 {
			o.Mode = RootsAppend
		}
	}
	return o
}

func resolvePreparedTrust(o ServerTrust, previous *adtls.PreparedTrust) (*adtls.PreparedTrust, error) {
	o = normalizeServerTrustMode(o)
	if previous != nil && previous.Matches(o) {
		return previous, nil
	}
	compiled, err := adtls.PrepareTrust(o)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve adtls.ErrFeatureUnavailable and trust-validation diagnostics.
	}
	return compiled, nil
}

func prepareServerTrust(o ServerTrust, previous *adtls.PreparedTrust) (ServerTrust, *adtls.PreparedTrust, error) {
	o = normalizeServerTrustMode(o)
	var owned [][]byte
	if len(o.Certificates) > 0 {
		owned = make([][]byte, len(o.Certificates))
		for i, der := range o.Certificates {
			owned[i] = bytes.Clone(der)
		}
	}
	o.Certificates = owned
	o.Allow, o.Deny = slices.Clone(o.Allow), slices.Clone(o.Deny)
	compiled, err := resolvePreparedTrust(o, previous)
	if err != nil {
		return ServerTrust{}, nil, err
	}
	return o, compiled, nil
}

func serverRoots(o ServerTrust) (*x509.CertPool, error) {
	prepared, err := resolvePreparedTrust(o, nil)
	if err != nil {
		return nil, err
	}
	return prepared.CertPool(), nil
}
