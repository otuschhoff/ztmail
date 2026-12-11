package mail

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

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
type CASelectorKind string

const (
	// CACertificateSHA256 matches the complete DER-encoded CA certificate.
	CACertificateSHA256 CASelectorKind = "certificate-sha256"
	// CASPKISHA256 matches the CA certificate's SubjectPublicKeyInfo.
	CASPKISHA256 CASelectorKind = "spki-sha256"
)

// CASelector identifies a CA by a certificate or public-key SHA-256 digest.
type CASelector struct {
	Kind   CASelectorKind
	Digest [sha256.Size]byte
}

// ServerTrust configures root sources, CA allow/deny restrictions and explicit
// verification exceptions. Deny rules and normal hostname checks remain enforced.
type ServerTrust struct {
	Mode                            RootMode
	Certificates                    [][]byte
	Allow, Deny                     []CASelector
	ExpiredServerCertificateGrace   time.Duration
	InsecureAllowUnverifiableIssuer bool
}

// ErrTLSFeatureUnavailable marks a trust-policy feature unsupported by the
// current platform, such as expiry grace with native system/append roots.
var ErrTLSFeatureUnavailable = adtls.ErrFeatureUnavailable

// ParseCASelector parses a 32-byte hexadecimal SHA-256 digest, allowing colons.
// Unknown selector kinds and invalid digest lengths or encoding are rejected.
func ParseCASelector(kind CASelectorKind, value string) (CASelector, error) {
	var prefix string
	switch kind {
	case CACertificateSHA256:
		prefix = string(adtls.CACertificateSHA256)
	case CASPKISHA256:
		prefix = string(adtls.CASPKISHA256)
	default:
		return CASelector{}, errors.New("invalid CA selector kind")
	}
	parsed, err := adtls.ParseCASelector(prefix + ":" + value)
	if err != nil {
		return CASelector{}, fmt.Errorf("CA selector requires a 32-byte SHA-256 digest in hexadecimal: %w", err)
	}
	return CASelector{Kind: kind, Digest: parsed.Digest}, nil
}

// ParseCASelectorLists parses four string lists of hex SHA-256 digests into
// validated allow and deny CA selector slices.
func ParseCASelectorLists(allowCert, denyCert, allowSPKI, denySPKI []string) ([]CASelector, []CASelector, error) {
	allow, deny, err := adtls.ParseCASelectorLists(allowCert, denyCert, allowSPKI, denySPKI)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // Preserve adtls selector-validation diagnostics.
	}
	return fromADSelectors(allow), fromADSelectors(deny), nil
}

func fromADSelectors(selectors []adtls.CASelector) []CASelector {
	if len(selectors) == 0 {
		return nil
	}
	out := make([]CASelector, len(selectors))
	for i, s := range selectors {
		kind := CACertificateSHA256
		if s.Kind == adtls.CASPKISHA256 {
			kind = CASPKISHA256
		}
		out[i] = CASelector{Kind: kind, Digest: s.Digest}
	}
	return out
}

type preparedServerTrust struct {
	mode            RootMode
	certDigests     [][sha256.Size]byte
	allow           []CASelector
	deny            []CASelector
	expiryGrace     time.Duration
	allowUnverified bool
	trust           *adtls.PreparedTrust
}

func toADSelectors(selectors []CASelector) ([]adtls.CASelector, error) {
	if len(selectors) == 0 {
		return nil, nil
	}
	out := make([]adtls.CASelector, len(selectors))
	for i, s := range selectors {
		switch s.Kind {
		case CACertificateSHA256:
			out[i] = adtls.CASelector{Kind: adtls.CACertificateSHA256, Digest: s.Digest}
		case CASPKISHA256:
			out[i] = adtls.CASelector{Kind: adtls.CASPKISHA256, Digest: s.Digest}
		default:
			return nil, errors.New("invalid CA selector kind")
		}
	}
	return out, nil
}

func toADTrust(o ServerTrust) (adtls.ServerTrust, error) {
	allow, err := toADSelectors(o.Allow)
	if err != nil {
		return adtls.ServerTrust{}, err
	}
	deny, err := toADSelectors(o.Deny)
	if err != nil {
		return adtls.ServerTrust{}, err
	}
	return adtls.ServerTrust{
		Mode:                            o.Mode,
		Certificates:                    o.Certificates,
		Allow:                           allow,
		Deny:                            deny,
		ExpiredServerCertificateGrace:   o.ExpiredServerCertificateGrace,
		InsecureAllowUnverifiableIssuer: o.InsecureAllowUnverifiableIssuer,
	}, nil
}

func cloneServerTrust(o ServerTrust) (ServerTrust, error) {
	trust, _, err := prepareServerTrust(o, nil)
	return trust, err
}

func prepareServerTrust(o ServerTrust, previous *preparedServerTrust) (ServerTrust, *preparedServerTrust, error) {
	if o.Mode == "" {
		o.Mode = RootsSystem
		if len(o.Certificates) > 0 {
			o.Mode = RootsAppend
		}
	}
	owned := make([][]byte, len(o.Certificates))
	for i, der := range o.Certificates {
		owned[i] = bytes.Clone(der)
	}
	o.Certificates = owned
	o.Allow, o.Deny = slices.Clone(o.Allow), slices.Clone(o.Deny)
	if previous != nil && preparedTrustMatches(o, previous) {
		return o, previous, nil
	}
	adTrust, err := toADTrust(o)
	if err != nil {
		return ServerTrust{}, nil, err
	}
	compiled, err := adtls.PrepareTrust(adTrust)
	if err != nil {
		return ServerTrust{}, nil, err //nolint:wrapcheck // Preserve adtls.ErrFeatureUnavailable and trust-validation diagnostics.
	}
	digests := make([][sha256.Size]byte, len(owned))
	for i, der := range owned {
		digests[i] = sha256.Sum256(der)
	}
	return o, &preparedServerTrust{
		mode:            o.Mode,
		certDigests:     digests,
		allow:           slices.Clone(o.Allow),
		deny:            slices.Clone(o.Deny),
		expiryGrace:     o.ExpiredServerCertificateGrace,
		allowUnverified: o.InsecureAllowUnverifiableIssuer,
		trust:           compiled,
	}, nil
}

func preparedTrustMatches(o ServerTrust, previous *preparedServerTrust) bool {
	if previous == nil || previous.trust == nil ||
		previous.mode != o.Mode ||
		previous.expiryGrace != o.ExpiredServerCertificateGrace ||
		previous.allowUnverified != o.InsecureAllowUnverifiableIssuer ||
		!slices.Equal(previous.allow, o.Allow) ||
		!slices.Equal(previous.deny, o.Deny) ||
		len(previous.certDigests) != len(o.Certificates) {
		return false
	}
	for i, der := range o.Certificates {
		if sha256.Sum256(der) != previous.certDigests[i] {
			return false
		}
	}
	return true
}

func serverRoots(o ServerTrust) (*x509.CertPool, error) {
	_, prepared, err := prepareServerTrust(o, nil)
	if err != nil {
		return nil, err
	}
	return prepared.trust.CertPool(), nil
}

func selectorMatches(selector CASelector, cert *x509.Certificate) bool {
	kind := adtls.CACertificateSHA256
	if selector.Kind == CASPKISHA256 {
		kind = adtls.CASPKISHA256
	}
	return (adtls.CASelector{Kind: kind, Digest: selector.Digest}).Matches(cert)
}
