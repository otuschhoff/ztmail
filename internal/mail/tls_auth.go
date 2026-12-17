package mail

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/smtp"
	"net/textproto"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/ad/adtls"
)

const (
	smtpAuthChallengeCode = 334
	smtpAuthSuccessCode   = 235
)

// CertificateInfo records certificate metadata and estimated classical key
// strength; those attributes alone do not prove peer trust or authentication.
type CertificateInfo = adtls.CertificateInfo

// ServerVerificationInfo distinguishes issuer trust from acceptance under
// configured TLS policy, including which explicit exceptions were actually used.
type ServerVerificationInfo = adtls.ServerVerificationInfo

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
	prepared, err := resolvePreparedTrust(o.serverTrust, o.preparedTrust)
	if err != nil {
		return nil, nil, err
	}
	if o.serverTrust.ExpiredServerCertificateGrace > 0 || o.serverTrust.InsecureAllowUnverifiableIssuer {
		detail := fmt.Sprintf(
			"explicit insecure server TLS options: expiry grace=%s; unverifiable issuer=%t; "+
				"hostname and non-exempt checks remain required",
			o.serverTrust.ExpiredServerCertificateGrace,
			o.serverTrust.InsecureAllowUnverifiableIssuer,
		)
		authenticationWarning(o, log, "Server TLS policy", detail)
		if outputErr := CheckOutput(log, o.report, false); outputErr != nil {
			return nil, nil, outputErr
		}
	}
	var clientCert *tls.Certificate
	if method != AuthGSSAPI {
		clientCert = o.clientCertificate
	}
	config, sdkEvidence, err := adtls.TLSConfig(o.relay, prepared, clientCert, adtls.ConfigOptions{
		OnVerified: func(state tls.ConnectionState, info adtls.ServerVerificationInfo) error {
			return recordVerifiedServer(state, info, o, log, evidence)
		},
	})
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // Preserve adtls TLS configuration and client-certificate validation diagnostics.
	}
	if clientInfo := sdkEvidence.ClientCertificate(); clientInfo != nil {
		evidence.ClientCertificate = clientInfo
	}
	if origGetter := config.GetClientCertificate; origGetter != nil {
		config.GetClientCertificate = func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, getErr := origGetter(req)
			evidence.ClientCertificateRequested = sdkEvidence.ClientCertificateRequested()
			evidence.ClientCertificatePresented = sdkEvidence.ClientCertificatePresented()
			return cert, getErr
		}
	}
	return config, evidence, nil
}

func recordVerifiedServer(
	state tls.ConnectionState,
	info adtls.ServerVerificationInfo,
	o options,
	log io.Writer,
	evidence *AuthenticationResult,
) error {
	evidence.ServerVerification = info
	if info.ExpiryExceptionUsed || info.IssuerExceptionUsed {
		serverSHA256 := "<none>"
		if len(state.PeerCertificates) > 0 {
			if certInfo := adtls.DescribeCertificate(state.PeerCertificates[0]); certInfo != nil {
				serverSHA256 = certInfo.SHA256
			}
		}
		detail := fmt.Sprintf(
			"server verification relaxed: expired leaf=%t; expiry age=%s; grace limit=%s; "+
				"untrusted issuer=%t; server SHA256=%s",
			info.ExpiryExceptionUsed,
			evidence.ServerVerification.ExpiredLeafAge,
			o.serverTrust.ExpiredServerCertificateGrace,
			info.IssuerExceptionUsed,
			serverSHA256,
		)
		authenticationWarning(o, log, "Server TLS verification exception", detail)
	}
	return CheckOutput(log, o.report, false)
}

func authenticationWarning(o options, log io.Writer, step, detail string) {
	report := reportOrNoop(o.report)
	report.Line("WARN", step, detail)
	if o.warning != nil || !report.Verbose() {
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
	reportOrNoop(o.report).AuthenticationResult(result)
	if o.authentication != nil {
		if result.ClientCertificate != nil {
			copyCertificate := *result.ClientCertificate
			result.ClientCertificate = &copyCertificate
		}
		o.authentication(result)
	}
}
