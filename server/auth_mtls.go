package server

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/netip"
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
	// SkipClientEKUCheck disables strict TLS clientAuth EKU validation when
	// true. Keep false in production.
	SkipClientEKUCheck bool
	// PrincipalFromCert optionally overrides how Identity.Principal is derived
	// from the verified leaf certificate. When nil, [adtls.ExtractClientPrincipal]
	// is used (AD UPN/PKINIT SAN -> Email SAN -> DNS SAN -> CommonName).
	PrincipalFromCert func(*x509.Certificate) (string, error)
}

type mtlsAuthenticator struct {
	trust               *adtls.PreparedTrust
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
		extract = adtls.ExtractClientPrincipal
	}
	return &mtlsAuthenticator{
		trust:               prepared,
		requireExternalAuth: cfg.RequireExternalAuth,
		skipEKU:             cfg.SkipClientEKUCheck,
		principalFromCert:   extract,
	}, nil
}

func (a *mtlsAuthenticator) verify(state tls.ConnectionState, peer netip.AddrPort, now time.Time) (Identity, error) {
	if _, err := a.trust.VerifyClient(state.PeerCertificates, now, adtls.ClientVerifyOptions{
		SkipEKUCheck: a.skipEKU,
	}); err != nil {
		return Identity{}, fmt.Errorf("verify mTLS client certificate: %w", err)
	}
	leaf := state.PeerCertificates[0]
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
