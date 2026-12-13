package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
)

// MTLSConfig configures TLS client-certificate authentication and optional
// SMTP AUTH EXTERNAL confirmation.
type MTLSConfig struct {
	// ClientTrust configures the trusted client CA roots and CA allow/deny
	// SHA-256 selectors used to verify presented client certificates.
	ClientTrust adtls.ServerTrust
	// RequireExternalAuth requires the client to send SMTP AUTH EXTERNAL after
	// presenting a verified TLS client certificate.
	RequireExternalAuth bool
	// SkipClientEKUCheck disables strict TLS clientAuth EKU validation via
	// [adtls.ValidateClientCertificate] when true. Keep false in production.
	SkipClientEKUCheck bool
	// PrincipalFromCert optionally overrides how Identity.Principal is derived
	// from the verified leaf certificate. When nil, the first EmailAddress SAN,
	// DNSName SAN, or Subject CommonName is used.
	PrincipalFromCert func(*x509.Certificate) (string, error)
}

type mtlsAuthenticator struct {
	trust               *adtls.PreparedTrust
	allow               []adtls.CASelector
	deny                []adtls.CASelector
	requireExternalAuth bool
	skipEKU             bool
	principalFromCert   func(*x509.Certificate) (string, error)
}

func compileMTLS(cfg *MTLSConfig) (*mtlsAuthenticator, error) {
	if cfg == nil {
		return nil, nil
	}
	prepared, err := adtls.PrepareTrust(cfg.ClientTrust)
	if err != nil {
		return nil, fmt.Errorf("prepare mTLS client trust: %w", err)
	}
	extract := cfg.PrincipalFromCert
	if extract == nil {
		extract = defaultCertPrincipal
	}
	return &mtlsAuthenticator{
		trust:               prepared,
		allow:               append([]adtls.CASelector(nil), cfg.ClientTrust.Allow...),
		deny:                append([]adtls.CASelector(nil), cfg.ClientTrust.Deny...),
		requireExternalAuth: cfg.RequireExternalAuth,
		skipEKU:             cfg.SkipClientEKUCheck,
		principalFromCert:   extract,
	}, nil
}

func (a *mtlsAuthenticator) verify(state tls.ConnectionState, peer netip.AddrPort, now time.Time) (Identity, error) {
	if len(state.PeerCertificates) == 0 {
		return Identity{}, errors.New("no TLS client certificate presented")
	}
	leaf := state.PeerCertificates[0]
	if !a.skipEKU {
		if err := validatePeerClientLeaf(leaf); err != nil {
			return Identity{}, err
		}
	}
	chains, err := a.verifyChains(state.PeerCertificates, now)
	if err != nil {
		return Identity{}, err
	}
	if !a.matchesCAPolicy(chains) {
		return Identity{}, fmt.Errorf("client certificate chain rejected: %w", adtls.ErrCAPolicyRejected)
	}
	principal, err := a.principalFromCert(leaf)
	if err != nil {
		return Identity{}, fmt.Errorf("extract client certificate principal: %w", err)
	}
	stateCopy := state
	return Identity{
		Method:     AuthMTLS,
		Principal:  principal,
		PeerAddr:   peer,
		TLS:        &stateCopy,
		ClientCert: adtls.DescribeCertificate(leaf),
	}, nil
}

func (a *mtlsAuthenticator) verifyChains(certs []*x509.Certificate, now time.Time) ([][]*x509.Certificate, error) {
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		Roots:         a.trust.CertPool(),
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if a.skipEKU {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return nil, fmt.Errorf("verify client certificate chain: %w", err)
	}
	return chains, nil
}

func (a *mtlsAuthenticator) matchesCAPolicy(chains [][]*x509.Certificate) bool {
	if len(chains) == 0 {
		return false
	}
	if len(a.allow) == 0 && len(a.deny) == 0 {
		return true
	}
	for _, chain := range chains {
		if chainSatisfiesPolicy(chain, a.allow, a.deny) {
			return true
		}
	}
	return false
}

func chainSatisfiesPolicy(chain []*x509.Certificate, allow, deny []adtls.CASelector) bool {
	if len(chain) < 2 {
		return false
	}
	cas := chain[1:]
	for _, ca := range cas {
		for _, d := range deny {
			if d.Matches(ca) {
				return false
			}
		}
	}
	if len(allow) == 0 {
		return true
	}
	for _, ca := range cas {
		for _, al := range allow {
			if al.Matches(ca) {
				return true
			}
		}
	}
	return false
}

func validatePeerClientLeaf(leaf *x509.Certificate) error {
	if leaf == nil {
		return errors.New("client certificate is nil")
	}
	if leaf.IsCA {
		return errors.New("CA certificate cannot be used as a client leaf certificate")
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("client certificate lacks KeyUsageDigitalSignature")
	}
	return nil
}

func defaultCertPrincipal(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", errors.New("client certificate is nil")
	}
	if len(cert.EmailAddresses) > 0 && strings.TrimSpace(cert.EmailAddresses[0]) != "" {
		return strings.TrimSpace(cert.EmailAddresses[0]), nil
	}
	if len(cert.DNSNames) > 0 && strings.TrimSpace(cert.DNSNames[0]) != "" {
		return strings.TrimSpace(cert.DNSNames[0]), nil
	}
	if cn := strings.TrimSpace(cert.Subject.CommonName); cn != "" {
		return cn, nil
	}
	return "", errors.New("client certificate has no email SAN, DNS SAN, or CommonName")
}
