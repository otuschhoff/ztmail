package mail

import (
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
)

// PrepareAuthentication validates authentication/trust settings and copies
// mutable certificate metadata and trust input. The signing key stays borrowed
// and must remain immutable and concurrency-safe; validity is checked per operation.
func PrepareAuthentication(c Config) (Config, error) {
	if c.Auth == "" {
		c.Auth = AuthGSSAPI
	}
	if err := validateAuthMode(c.Auth, c.ClientCertificate); err != nil {
		return Config{}, err
	}
	var err error
	c.ServerTrust, c.preparedTrust, err = prepareServerTrust(c.ServerTrust, c.preparedTrust)
	if err != nil {
		return Config{}, err
	}
	if c.TLSMode == tlsOff && hasTLSOffConflict(c) {
		return Config{}, errors.New("TLS authentication/trust options cannot be used with TLS off")
	}
	if c.ClientCertificate != nil {
		c.ClientCertificate, err = adtls.CloneClientCertificate(c.ClientCertificate)
		if err != nil {
			return Config{}, err //nolint:wrapcheck // Preserve adtls.ErrClientCertificateInvalid identity and diagnostics.
		}
	}
	return c, nil
}

func validateAuthMode(mode AuthMode, clientCert *tls.Certificate) error {
	switch mode {
	case AuthGSSAPI:
		if clientCert != nil {
			return errors.New("GSSAPI cannot be combined with a TLS client certificate")
		}
	case AuthMTLS, AuthMTLSExternal:
		if clientCert == nil {
			return errors.New("mTLS requires a client certificate and private key")
		}
	default:
		return errors.New("authentication method must be gssapi, mtls, or mtls-external")
	}
	return nil
}

func hasTLSOffConflict(c Config) bool {
	return c.Auth != AuthGSSAPI ||
		c.ServerTrust.Mode != RootsSystem ||
		len(c.ServerTrust.Allow)+len(c.ServerTrust.Deny) > 0 ||
		c.ServerTrust.ExpiredServerCertificateGrace > 0 ||
		c.ServerTrust.InsecureAllowUnverifiableIssuer
}

func validateClientCertificate(cert *tls.Certificate, now time.Time) error {
	return adtls.ValidateClientCertificate(cert, adtls.ClientCertTLS, now) //nolint:wrapcheck // Preserve adtls.ErrClientCertificateInvalid identity and diagnostics.
}

// LoadClientCertificate reads a PEM certificate chain and matching signing key.
// The key must be a regular owner-private file; raw key bytes are cleared after parsing.
func LoadClientCertificate(certPath, keyPath string) (*tls.Certificate, error) {
	return adtls.LoadClientCertificate(certPath, keyPath) //nolint:wrapcheck // Preserve adtls file-guard and certificate validation diagnostics.
}

// LoadServerCAs returns owned DER bytes from a nonempty certificate-only PEM
// bundle, rejecting malformed entries and extraneous non-certificate content
// before, between, or after valid certificates.
// Signing-CA suitability is checked later when preparing trust.
func LoadServerCAs(path string) ([][]byte, error) {
	certs, err := adtls.LoadCABundle(path)
	if err != nil {
		return nil, fmt.Errorf("SMTP CA bundle: %w", err)
	}
	return certs, nil
}
