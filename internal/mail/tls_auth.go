package mail

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/smtp"
	"net/textproto"
	"slices"
	"strings"
	"time"
)

const (
	smtpAuthChallengeCode = 334
	smtpAuthSuccessCode   = 235
)

// CertificateInfo records certificate metadata and estimated classical key
// strength; those attributes alone do not prove peer trust or authentication.
type CertificateInfo struct {
	Subject              string    `json:"subject"`
	Issuer               string    `json:"issuer"`
	SHA256               string    `json:"sha256"`
	NotBefore            time.Time `json:"not_before"`
	NotAfter             time.Time `json:"not_after"`
	PublicKeyAlgorithm   string    `json:"public_key_algorithm"`
	SignatureAlgorithm   string    `json:"signature_algorithm"`
	PublicKey            string    `json:"public_key"`
	ClassicalKeyStrength int       `json:"classical_key_strength_bits"`
}

// ServerVerificationInfo distinguishes issuer trust from acceptance under
// configured TLS policy, including which explicit exceptions were actually used.
type ServerVerificationInfo struct {
	RootMode                  RootMode      `json:"root_mode"`
	AnchorSHA256              string        `json:"anchor_sha256"`
	Trusted                   bool          `json:"trusted_issuer"`
	PolicyPassed              bool          `json:"policy_passed"`
	AllowConfigured           bool          `json:"ca_allow_configured"`
	DenyConfigured            bool          `json:"ca_deny_configured"`
	ExpiryGrace               time.Duration `json:"expiry_grace_nanoseconds"`
	ExpiredLeafAge            time.Duration `json:"expired_leaf_age_nanoseconds"`
	IssuerExceptionConfigured bool          `json:"issuer_exception_configured"`
	ExpiryExceptionUsed       bool          `json:"expiry_exception_used"`
	IssuerExceptionUsed       bool          `json:"issuer_exception_used"`
}

// AuthenticationResult separates TLS, client-certificate and SMTP AUTH evidence.
// Local certificate metadata and authentication success do not prove delivery.
type AuthenticationResult struct {
	Method                     AuthMode               `json:"method"`
	TLSEstablished             bool                   `json:"tls_established"`
	ClientCertificateRequested bool                   `json:"client_certificate_requested"`
	ClientCertificatePresented bool                   `json:"client_certificate_presented"`
	SMTPAuthConfirmed          bool                   `json:"smtp_auth_confirmed"`
	ClientCertificate          *CertificateInfo       `json:"client_certificate,omitempty"`
	ServerVerification         ServerVerificationInfo `json:"server_verification"`
}

func certificateInfo(cert *x509.Certificate) *CertificateInfo {
	hash := sha256.Sum256(cert.Raw)
	key, strength := publicKeyStrength(cert.PublicKey)
	return &CertificateInfo{
		Subject:              cert.Subject.String(),
		Issuer:               cert.Issuer.String(),
		SHA256:               hex.EncodeToString(hash[:]),
		NotBefore:            cert.NotBefore,
		NotAfter:             cert.NotAfter,
		PublicKeyAlgorithm:   cert.PublicKeyAlgorithm.String(),
		SignatureAlgorithm:   cert.SignatureAlgorithm.String(),
		PublicKey:            key,
		ClassicalKeyStrength: strength,
	}
}

func authenticationTLS(o options, log io.Writer) (*tls.Config, *AuthenticationResult, error) {
	log = TrackOutput(log)
	method := o.auth
	if method == "" {
		method = AuthGSSAPI
	}
	evidence := new(AuthenticationResult)
	evidence.Method = method

	evidence.ServerVerification.RootMode = o.serverTrust.Mode
	if evidence.ServerVerification.RootMode == "" {
		evidence.ServerVerification.RootMode = RootsSystem
	}
	evidence.ServerVerification.ExpiryGrace = o.serverTrust.ExpiredServerCertificateGrace
	evidence.ServerVerification.IssuerExceptionConfigured = o.serverTrust.InsecureAllowUnverifiableIssuer
	evidence.ServerVerification.AllowConfigured = len(o.serverTrust.Allow) > 0
	evidence.ServerVerification.DenyConfigured = len(o.serverTrust.Deny) > 0
	roots, err := preparedServerRoots(o.serverTrust, o.preparedTrust)
	if err != nil {
		return nil, nil, err
	}
	config := new(tls.Config)
	config.ServerName = o.relay
	config.MinVersion = tls.VersionTLS12
	config.RootCAs = roots

	relaxed := o.serverTrust.ExpiredServerCertificateGrace > 0 || o.serverTrust.InsecureAllowUnverifiableIssuer
	if relaxed {
		detail := fmt.Sprintf(
			"explicit insecure server TLS options: expiry grace=%s; unverifiable issuer=%t; "+
				"hostname and non-exempt checks remain required",
			o.serverTrust.ExpiredServerCertificateGrace,
			o.serverTrust.InsecureAllowUnverifiableIssuer,
		)
		authenticationWarning(o, log, "Server TLS policy", detail)
		if err := CheckOutput(log, o.report, false); err != nil {
			return nil, nil, err
		}
		// The paired callback below enforces every non-exempt check.
		config.InsecureSkipVerify = true
	}
	config.VerifyConnection = func(state tls.ConnectionState) error {
		return verifyAuthenticationConnection(state, roots, o, log, evidence, relaxed)
	}
	if method != AuthGSSAPI {
		if err := configureClientAuthentication(config, o.clientCertificate, evidence); err != nil {
			return nil, nil, err
		}
	}
	return config, evidence, nil
}

func verifyAuthenticationConnection(state tls.ConnectionState, roots *x509.CertPool, o options, log io.Writer, evidence *AuthenticationResult, relaxed bool) error {
	now := time.Now()
	var verification serverVerification
	var err error
	if relaxed {
		verification, err = verifyServerCertificate(state.PeerCertificates, roots, o.serverTrust, o.relay, now)
	} else {
		verification.chain, err = acceptableServerChain(state.VerifiedChains, o.serverTrust, now)
	}
	if err != nil {
		return err
	}
	if len(verification.chain) == 0 {
		return errors.New("server verification produced no certificate chain")
	}
	anchor := verification.chain[len(verification.chain)-1]
	evidence.ServerVerification.AnchorSHA256 = certificateInfo(anchor).SHA256
	evidence.ServerVerification.PolicyPassed = true
	evidence.ServerVerification.Trusted = !verification.issuerUsed
	evidence.ServerVerification.ExpiryExceptionUsed = verification.expiryUsed
	if verification.expiryUsed {
		evidence.ServerVerification.ExpiredLeafAge = now.Sub(state.PeerCertificates[0].NotAfter)
	}
	evidence.ServerVerification.IssuerExceptionUsed = verification.issuerUsed
	if verification.expiryUsed || verification.issuerUsed {
		detail := fmt.Sprintf(
			"server verification relaxed: expired leaf=%t; expiry age=%s; grace limit=%s; "+
				"untrusted issuer=%t; server SHA256=%s",
			verification.expiryUsed,
			evidence.ServerVerification.ExpiredLeafAge,
			o.serverTrust.ExpiredServerCertificateGrace,
			verification.issuerUsed,
			certificateInfo(state.PeerCertificates[0]).SHA256,
		)
		authenticationWarning(o, log, "Server TLS verification exception", detail)
	}
	return CheckOutput(log, o.report, false)
}

func configureClientAuthentication(config *tls.Config, certificate *tls.Certificate, evidence *AuthenticationResult) error {
	if err := validateClientCertificate(certificate, time.Now()); err != nil {
		return err
	}
	evidence.ClientCertificate = certificateInfo(certificate.Leaf)
	config.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		evidence.ClientCertificateRequested = true
		if err := validateClientCertificate(certificate, time.Now()); err != nil {
			return nil, err
		}
		if err := request.SupportsCertificate(certificate); err != nil {
			return nil, fmt.Errorf("client certificate incompatible with relay request: %w", err)
		}
		evidence.ClientCertificatePresented = true
		return certificate, nil
	}
	return nil
}

func authenticationWarning(o options, log io.Writer, step, detail string) {
	o.report.Line("WARN", step, detail)
	if o.warning != nil || o.report == nil || !o.report.verbose {
		warn(o, log, fmt.Errorf("%s: %s", step, detail))
	}
}

func externalAuthentication(c *smtp.Client) error {
	ok, mechanisms := c.Extension("AUTH")
	if !ok ||
		!slices.ContainsFunc(
			strings.Fields(mechanisms),
			func(s string) bool { return strings.EqualFold(s, "EXTERNAL") },
		) {
		return errors.New("relay does not advertise AUTH EXTERNAL after TLS")
	}
	command := func(value string) (int, string, error) {
		id, err := c.Text.Cmd("%s", value)
		if err != nil {
			return 0, "", err //nolint:wrapcheck // SMTP command errors pass through unchanged, as do ReadResponse errors.
		}
		c.Text.StartResponse(id)
		defer c.Text.EndResponse(id)
		return c.Text.ReadResponse(0)
	}
	code, message, err := command("AUTH EXTERNAL =")
	if err != nil {
		return err
	}
	if code == smtpAuthChallengeCode {
		if message != "" {
			return errors.New("unexpected non-empty SMTP EXTERNAL challenge")
		}
		code, message, err = command("=")
		if err != nil {
			return err
		}
	}
	if code != smtpAuthSuccessCode {
		return &textproto.Error{Code: code, Msg: message}
	}
	return nil
}

func reportAuthentication(o options, result AuthenticationResult) {
	o.report.authenticationResult(result)
	if o.authentication != nil {
		if result.ClientCertificate != nil {
			copyCertificate := *result.ClientCertificate
			result.ClientCertificate = &copyCertificate
		}
		o.authentication(result)
	}
}

func (r *TestReport) authenticationResult(result AuthenticationResult) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if result.ClientCertificate != nil {
		copyCertificate := *result.ClientCertificate
		result.ClientCertificate = &copyCertificate
	}
	r.authentication = result
	if result.Method != AuthGSSAPI {
		previous := r.values["Authentication"]
		r.values[reportAuthMethod] = string(result.Method)
		switch {
		case result.SMTPAuthConfirmed:
			r.values["Authentication"] = "OK (SMTP AUTH EXTERNAL confirmed)"
		case result.Method == AuthMTLS && result.ClientCertificatePresented:
			r.values["Authentication"] = "Certificate presented; no SMTP AUTH; relay authorization not independently confirmed"
		case result.ClientCertificatePresented:
			r.values["Authentication"] = "Certificate presented; SMTP AUTH not confirmed"
		default:
			r.values["Authentication"] = "Client certificate not presented; SMTP AUTH not confirmed"
		}
		if strings.HasPrefix(previous, "FAILED:") {
			r.values["Authentication"] = previous + "; " + r.values["Authentication"]
		}
		policy := result.ServerVerification
		if result.TLSEstablished && (policy.ExpiryExceptionUsed || policy.IssuerExceptionUsed) {
			r.values["Transport security"] = fmt.Sprintf(
				"WARNING: TLS established under explicit exceptions (expired leaf=%t; untrusted "+
					"issuer=%t); not strict verification",
				policy.ExpiryExceptionUsed,
				policy.IssuerExceptionUsed,
			)
		}
	}
}

// AuthenticationMethod selects the reported method, defaulting to GSSAPI.
// Certificate methods mark Kerberos identity and credential fields inapplicable.
func (r *TestReport) AuthenticationMethod(method AuthMode) {
	if r == nil {
		return
	}
	if method == "" {
		method = AuthGSSAPI
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.authentication.Method = method
	r.values[reportAuthMethod] = strings.ToUpper(string(method))
	if method != AuthGSSAPI {
		r.values[reportAuthMethod] = string(method)
		for _, key := range []string{reportUser, reportSPN, reportCredentialSource} {
			r.values[key] = "Not applicable (certificate authentication; no Kerberos)"
		}
	}
}
