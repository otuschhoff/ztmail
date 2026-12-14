package client

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/adcli"
	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/ztmail/internal/rfc5322"
)

// DefaultRelay returns the conventional Zero-Trust mail gateway hostname
// ("mailgw.<domain>") for domain.
func DefaultRelay(domain string) string {
	return "mailgw." + domain
}

// DefaultSPN returns the conventional SMTP Kerberos service principal name
// ("smtp/<relay>") for relay.
func DefaultSPN(relay string) string {
	return "smtp/" + relay
}

// Target holds SMTP submission target and Kerberos naming settings.
type Target struct {
	Auth     AuthMode
	Domain   string
	Realm    string
	Relay    string
	Hostname string
	SPN      string
}

// ResolveTarget normalizes and validates t, applying default Relay
// ("mailgw.<Domain>"), default Hostname ("localhost"), and for GSSAPI mode
// default Realm (uppercase Domain) and default SPN ("smtp/<Relay>").
func ResolveTarget(t Target) (Target, error) {
	if t.Auth == "" {
		t.Auth = AuthGSSAPI
	}
	switch t.Auth {
	case AuthGSSAPI, AuthMTLS, AuthMTLSExternal:
	default:
		return t, errors.New("authentication method must be gssapi, mtls, or mtls-external")
	}
	var err error
	t.Domain, err = dns.NormalizeHostname(t.Domain)
	if err != nil {
		return t, fmt.Errorf("AD domain: %w", err)
	}
	if t.Relay == "" {
		t.Relay = DefaultRelay(t.Domain)
	}
	t.Relay, err = dns.NormalizeHostname(t.Relay)
	if err != nil {
		return t, fmt.Errorf("relay: %w", err)
	}
	if t.Hostname == "" {
		t.Hostname = defaultHostname
	}
	t.Hostname, err = dns.NormalizeHostname(t.Hostname)
	if err != nil {
		return t, fmt.Errorf("EHLO hostname: %w", err)
	}
	return resolveTargetKerberos(t)
}

func resolveTargetKerberos(t Target) (Target, error) {
	if t.Realm == "" && t.Auth == AuthGSSAPI {
		t.Realm = strings.ToUpper(t.Domain)
	}
	if t.Realm != "" {
		realm, err := kerberos.ValidateRealm(t.Realm)
		if err != nil {
			return t, err //nolint:wrapcheck // Preserve kerberos.ValidateRealm error wording.
		}
		t.Realm = realm
	}
	if t.SPN == "" && t.Auth == AuthGSSAPI {
		t.SPN = DefaultSPN(t.Relay)
	}
	if t.SPN != "" {
		spn, err := kerberos.ValidateSPN(t.SPN)
		if err != nil {
			return t, fmt.Errorf("invalid SMTP service principal: %w", err)
		}
		t.SPN = spn
	}
	return t, nil
}

// ValidateSenderAddress trims value, rejects control characters, requires a
// fully qualified mailbox containing '@', and returns its canonical RFC 5322
// envelope address.
func ValidateSenderAddress(value string) (string, error) {
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("sender address contains a forbidden control character")
	}
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "@") {
		return "", errors.New("sender address must be a fully qualified mailbox, e.g. user@example.com")
	}
	address, err := rfc5322.EnvelopeAddress(value, "", false)
	if err != nil {
		return "", fmt.Errorf("sender address: %w", err)
	}
	return address, nil
}

// NormalizeRecipients validates and normalizes each recipient mailbox against
// domain, returning a newly allocated slice in input order.
func NormalizeRecipients(recipients []string, domain string) ([]string, error) {
	if len(recipients) == 0 {
		return nil, nil
	}
	out := make([]string, len(recipients))
	for i, recipient := range recipients {
		addr, err := rfc5322.EnvelopeAddress(recipient, domain, false)
		if err != nil {
			return nil, fmt.Errorf("recipient %q: %w", recipient, err)
		}
		out[i] = addr
	}
	return out, nil
}

// TLSFiles describes filesystem paths and policy inputs for loading a TLS
// client certificate and SMTP [ServerTrust] configuration.
type TLSFiles struct {
	ClientCertPath                  string
	ClientKeyPath                   string
	CAPath                          string
	RootMode                        RootMode
	AllowCertSHA256                 []string
	DenyCertSHA256                  []string
	AllowSPKISHA256                 []string
	DenySPKISHA256                  []string
	ExpiredServerCertificateGrace   time.Duration
	InsecureAllowUnverifiableIssuer bool
}

// ValidateTLSFiles validates authentication mode, TLS mode, and TLS file/trust
// policy combinations before reading certificate or CA files from disk.
func ValidateTLSFiles(auth AuthMode, tlsMode TLSMode, files TLSFiles) error {
	if auth == "" {
		auth = AuthGSSAPI
	}
	switch auth {
	case AuthGSSAPI:
		if files.ClientCertPath != "" || files.ClientKeyPath != "" {
			return errors.New("GSSAPI cannot include a client certificate or private key")
		}
	case AuthMTLS, AuthMTLSExternal:
		if files.ClientCertPath == "" || files.ClientKeyPath == "" {
			return errors.New("mTLS requires both a client certificate and private key")
		}
	default:
		return errors.New("authentication method must be gssapi, mtls, or mtls-external")
	}
	if files.ExpiredServerCertificateGrace < 0 {
		return errors.New("expired server certificate grace duration must not be negative")
	}
	if tlsMode == TLSOff && hasTLSFilesOffConflict(auth, files) {
		return errors.New("server TLS authentication/trust options cannot be combined with TLS off")
	}
	return nil
}

func hasTLSFilesOffConflict(auth AuthMode, files TLSFiles) bool {
	return auth != AuthGSSAPI ||
		files.CAPath != "" ||
		files.RootMode != "" ||
		len(files.AllowCertSHA256)+len(files.DenyCertSHA256)+len(files.AllowSPKISHA256)+len(files.DenySPKISHA256) > 0 ||
		files.ExpiredServerCertificateGrace != 0 ||
		files.InsecureAllowUnverifiableIssuer
}

// LoadAuthConfig loads an optional TLS client certificate/key pair, optional
// SMTP CA bundle, and CA allow/deny SHA-256 selector lists into a
// [*tls.Certificate] and [ServerTrust] ready for [Options] or [PrepareAuthentication].
func LoadAuthConfig(files TLSFiles) (*tls.Certificate, ServerTrust, error) {
	var clientCert *tls.Certificate
	var err error
	if files.ClientCertPath != "" || files.ClientKeyPath != "" {
		clientCert, err = adtls.LoadClientCertificate(files.ClientCertPath, files.ClientKeyPath)
		if err != nil {
			return nil, ServerTrust{}, err //nolint:wrapcheck // Preserve adtls client-certificate loading diagnostics.
		}
	}
	trust := ServerTrust{
		Mode:                            files.RootMode,
		ExpiredServerCertificateGrace:   files.ExpiredServerCertificateGrace,
		InsecureAllowUnverifiableIssuer: files.InsecureAllowUnverifiableIssuer,
	}
	if files.CAPath != "" {
		trust.Certificates, err = adtls.LoadCABundle(files.CAPath)
		if err != nil {
			return nil, ServerTrust{}, fmt.Errorf("SMTP CA bundle: %w", err)
		}
	}
	allow, deny, err := adtls.ParseCASelectorLists(
		files.AllowCertSHA256,
		files.DenyCertSHA256,
		files.AllowSPKISHA256,
		files.DenySPKISHA256,
	)
	if err != nil {
		return nil, ServerTrust{}, err //nolint:wrapcheck // Preserve adtls CA selector validation diagnostics.
	}
	trust.Allow = allow
	trust.Deny = deny
	return clientCert, trust, nil
}

// DNSOnlyCredentials returns a [kerberos.Options] value with all Kerberos
// credential and principal discovery methods disabled, suitable for building a
// DNS-only [*adclient.Client] for mTLS submission.
func DNSOnlyCredentials() kerberos.Options {
	return kerberos.Options{
		SourceMethods:    []kerberos.Source{},
		PrincipalMethods: []kerberos.PrincipalMethod{},
	}
}

// NewDNSOnlyAD constructs an AD-aware DNS-only [*adclient.Client] (with no
// Kerberos credentials or LDAP sign-in) suitable for mTLS [Options.AD].
// The caller owns the returned client and must call Close when done.
func NewDNSOnlyAD(cfg adcli.ClientConfig) (*adclient.Client, error) {
	settings, err := cfg.Build(DNSOnlyCredentials())
	if err != nil {
		return nil, fmt.Errorf("build DNS-only AD options: %w", err)
	}
	ad, err := adclient.NewAD(settings)
	if err != nil {
		return nil, fmt.Errorf("create DNS-only AD owner: %w", err)
	}
	return ad, nil
}
