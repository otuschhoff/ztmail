package mail

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"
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
type RootMode string

const (
	// RootsSystem uses the platform's system roots without custom CA certificates.
	RootsSystem RootMode = "system"
	// RootsAppend augments system roots with configured CA certificates.
	RootsAppend RootMode = "append"
	// RootsReplace uses only configured CA certificates.
	RootsReplace RootMode = "replace"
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
var ErrTLSFeatureUnavailable = errors.New("TLS feature unavailable on this platform")

// ParseCASelector parses a 32-byte hexadecimal SHA-256 digest, allowing colons.
// Unknown selector kinds and invalid digest lengths or encoding are rejected.
func ParseCASelector(kind CASelectorKind, value string) (CASelector, error) {
	if kind != CACertificateSHA256 && kind != CASPKISHA256 {
		return CASelector{}, errors.New("invalid CA selector kind")
	}
	normalized := strings.ReplaceAll(value, ":", "")
	raw, err := hex.DecodeString(normalized)
	if err != nil || len(raw) != sha256.Size {
		return CASelector{}, errors.New("CA selector requires a 32-byte SHA-256 digest in hexadecimal")
	}
	var digest [sha256.Size]byte
	copy(digest[:], raw)
	return CASelector{Kind: kind, Digest: digest}, nil
}

type preparedServerTrust struct {
	certificates []*x509.Certificate
	replaceRoots *x509.CertPool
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
	if err := validateServerTrust(o); err != nil {
		return ServerTrust{}, nil, err
	}
	var err error
	o.Certificates, previous, err = prepareTrustCertificates(o.Certificates, previous)
	if err != nil {
		return ServerTrust{}, nil, err
	}
	o.Allow, o.Deny = slices.Clone(o.Allow), slices.Clone(o.Deny)
	for _, selector := range append(slices.Clone(o.Allow), o.Deny...) {
		if selector.Kind != CACertificateSHA256 && selector.Kind != CASPKISHA256 {
			return ServerTrust{}, nil, errors.New("invalid CA selector kind")
		}
	}
	if o.Mode == RootsReplace && previous != nil && previous.replaceRoots == nil {
		// Do not mutate previously shared material when changing root mode.
		previous = &preparedServerTrust{certificates: previous.certificates, replaceRoots: x509.NewCertPool()}
		for _, cert := range previous.certificates {
			previous.replaceRoots.AddCert(cert)
		}
	}
	return o, previous, nil
}

func validateServerTrust(o ServerTrust) error {
	switch o.Mode {
	case RootsSystem:
		if len(o.Certificates) != 0 {
			return errors.New("system root mode cannot include custom CA certificates")
		}
	case RootsAppend, RootsReplace:
		if len(o.Certificates) == 0 {
			return errors.New("append/replace root mode requires CA certificates")
		}
	default:
		return errors.New("TLS root mode must be system, append, or replace")
	}
	if o.ExpiredServerCertificateGrace < 0 {
		return errors.New("server certificate expiry grace cannot be negative")
	}
	if o.ExpiredServerCertificateGrace > 0 && o.Mode != RootsReplace &&
		(runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "ios") {
		return fmt.Errorf(
			"%w: expiry grace with native system/append roots; use PEM replace mode",
			ErrTLSFeatureUnavailable,
		)
	}
	return nil
}

func trustCertificatesMatch(original [][]byte, previous *preparedServerTrust) bool {
	if previous == nil || len(previous.certificates) != len(original) {
		return false
	}
	for i, der := range original {
		if !bytes.Equal(der, previous.certificates[i].Raw) {
			return false
		}
	}
	return true
}

func prepareTrustCertificates(original [][]byte, previous *preparedServerTrust) ([][]byte, *preparedServerTrust, error) {
	owned := make([][]byte, len(original))
	reuse := trustCertificatesMatch(original, previous)
	if reuse {
		for i, der := range original {
			owned[i] = bytes.Clone(der)
		}
		return owned, previous, nil
	}
	if len(original) == 0 {
		return owned, nil, nil
	}
	prepared := &preparedServerTrust{certificates: make([]*x509.Certificate, len(original))}
	for i, der := range original {
		owned[i] = bytes.Clone(der)
		// Cached parser data owns bytes independently of returned, mutable trust input.
		cert, err := x509.ParseCertificate(bytes.Clone(der))
		if err != nil {
			return nil, nil, fmt.Errorf("TLS root certificate %d: %w", i+1, err)
		}
		if !cert.IsCA || !cert.BasicConstraintsValid ||
			(cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, nil, fmt.Errorf("TLS root certificate %d is not a signing CA", i+1)
		}
		prepared.certificates[i] = cert
	}
	return owned, prepared, nil
}

func serverRoots(o ServerTrust) (*x509.CertPool, error) {
	return preparedServerRoots(o, nil)
}

func preparedServerRoots(o ServerTrust, prepared *preparedServerTrust) (*x509.CertPool, error) {
	if o.Mode == RootsReplace && prepared != nil && prepared.replaceRoots != nil {
		return prepared.replaceRoots, nil
	}
	var roots *x509.CertPool
	if o.Mode == RootsReplace {
		roots = x509.NewCertPool()
	} else {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("system TLS roots: %w", err)
		}
		if roots == nil {
			return nil, errors.New("system TLS roots unavailable")
		}
	}
	for i, der := range o.Certificates {
		var cert *x509.Certificate
		if prepared != nil {
			cert = prepared.certificates[i]
		} else {
			var err error
			cert, err = x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("TLS CA certificate: %w", err)
			}
		}
		roots.AddCert(cert)
	}
	return roots, nil
}

func selectorMatches(selector CASelector, cert *x509.Certificate) bool {
	raw := cert.Raw
	if selector.Kind == CASPKISHA256 {
		raw = cert.RawSubjectPublicKeyInfo
	}
	return sha256.Sum256(raw) == selector.Digest
}

func acceptableServerChain(chains [][]*x509.Certificate, policy ServerTrust, now time.Time) ([]*x509.Certificate, error) {
	for _, chain := range chains {
		if len(chain) == 0 {
			continue
		}
		anchor := chain[len(chain)-1]
		if len(policy.Allow) > 0 &&
			!slices.ContainsFunc(policy.Allow, func(s CASelector) bool { return selectorMatches(s, anchor) }) {
			continue
		}
		if !serverChainDenied(chain, policy, now) {
			return chain, nil
		}
	}
	return nil, errors.New("no server certificate chain satisfies CA allow/deny and CA validity policy")
}

func serverChainDenied(chain []*x509.Certificate, policy ServerTrust, now time.Time) bool {
	for i, cert := range chain {
		if i == 0 && !cert.IsCA && len(chain) != 1 {
			continue
		}
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) ||
			slices.ContainsFunc(policy.Deny, func(s CASelector) bool { return selectorMatches(s, cert) }) {
			return true
		}
	}
	return false
}

type serverVerification struct {
	chain      []*x509.Certificate
	expiryUsed bool
	issuerUsed bool
}

func verifyServerCertificate(peer []*x509.Certificate, roots *x509.CertPool, policy ServerTrust, host string, now time.Time) (serverVerification, error) {
	if len(peer) == 0 {
		return serverVerification{}, errors.New("server presented no certificate")
	}
	leaf := peer[0]
	options := x509.VerifyOptions{
		DNSName: host, Roots: roots, CurrentTime: now, Intermediates: x509.NewCertPool(),
		KeyUsages:                 nil,
		MaxConstraintComparisions: 0,
		CertificatePolicies:       nil,
	}
	for _, cert := range peer[1:] {
		options.Intermediates.AddCert(cert)
	}
	checked := leaf
	usedExpiry := false
	if now.After(leaf.NotAfter) && policy.ExpiredServerCertificateGrace > 0 {
		if now.Sub(leaf.NotAfter) > policy.ExpiredServerCertificateGrace || leaf.IsCA {
			return serverVerification{}, errors.New("server leaf expiry exceeds grace or leaf is a CA")
		}
		copyLeaf := *leaf
		copyLeaf.NotAfter = now.Add(time.Nanosecond)
		checked, usedExpiry = &copyLeaf, true
	}
	chains, err := checked.Verify(options)
	if err == nil {
		chain, policyErr := acceptableServerChain(chains, policy, now)
		return serverVerification{
			chain: chain, expiryUsed: usedExpiry,
			issuerUsed: false,
		}, policyErr
	}
	var authority x509.UnknownAuthorityError
	if !policy.InsecureAllowUnverifiableIssuer || !errors.As(err, &authority) {
		return serverVerification{}, err //nolint:wrapcheck // Preserve the verifier's original error identity and diagnostic text.
	}
	return verifySuppliedServerPath(peer, checked, options, policy, now, usedExpiry, err)
}

func verifySuppliedServerPath(peer []*x509.Certificate, checked *x509.Certificate, options x509.VerifyOptions, policy ServerTrust, now time.Time, usedExpiry bool, originalErr error) (serverVerification, error) {
	for _, anchor := range peer {
		selfSignedLeaf, usable := usableSuppliedAnchor(anchor, peer, now, usedExpiry)
		if !usable {
			continue
		}
		options.Roots = x509.NewCertPool()
		if selfSignedLeaf {
			options.Roots.AddCert(checked)
		} else {
			options.Roots.AddCert(anchor)
		}
		chains, candidateErr := checked.Verify(options)
		if candidateErr != nil {
			continue
		}
		chain, candidateErr := acceptableServerChain(chains, policy, now)
		if candidateErr == nil {
			return serverVerification{chain: chain, expiryUsed: usedExpiry, issuerUsed: true}, nil
		}
	}
	return serverVerification{}, fmt.Errorf(
		"issuer exception could not establish a valid policy-acceptable supplied path: %w",
		originalErr,
	)
}

func usableSuppliedAnchor(anchor *x509.Certificate, peer []*x509.Certificate, now time.Time, usedExpiry bool) (bool, bool) {
	leaf := peer[0]
	selfSignedLeaf := anchor == leaf && bytes.Equal(leaf.RawSubject, leaf.RawIssuer) &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	if !selfSignedLeaf &&
		(!anchor.IsCA || !anchor.BasicConstraintsValid ||
			(anchor.KeyUsage != 0 && anchor.KeyUsage&x509.KeyUsageCertSign == 0)) {
		return selfSignedLeaf, false
	}
	if !selfSignedLeaf && slices.ContainsFunc(peer, func(parent *x509.Certificate) bool {
		return parent != anchor && bytes.Equal(anchor.RawIssuer, parent.RawSubject)
	}) {
		return selfSignedLeaf, false
	}
	if (now.Before(anchor.NotBefore) || now.After(anchor.NotAfter)) && (!selfSignedLeaf || !usedExpiry) {
		return selfSignedLeaf, false
	}
	return selfSignedLeaf, true
}
