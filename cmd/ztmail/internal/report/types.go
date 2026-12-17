// Package report implements rich terminal (tblx), plain-text, HTML, and JSON
// diagnostic reporting and testmail MIME generation for the ztmail CLI.
package report

import (
	"fmt"
	"strings"

	"github.com/otuschhoff/ztmail/client"
)

type (
	// AuthMode aliases client.AuthMode for report formatting.
	AuthMode = client.AuthMode
	// AuthenticationResult aliases client.AuthenticationResult for report evidence.
	AuthenticationResult = client.AuthenticationResult
	// CertificateInfo aliases client.CertificateInfo for certificate metadata.
	CertificateInfo = client.CertificateInfo
	// ServerVerificationInfo aliases client.ServerVerificationInfo for TLS verification details.
	ServerVerificationInfo = client.ServerVerificationInfo
)

const (
	// AuthGSSAPI aliases client.AuthGSSAPI.
	AuthGSSAPI = client.AuthGSSAPI
	// AuthMTLS aliases client.AuthMTLS.
	AuthMTLS = client.AuthMTLS
	// AuthMTLSExternal aliases client.AuthMTLSExternal.
	AuthMTLSExternal = client.AuthMTLSExternal
	// RootsSystem aliases client.RootsSystem.
	RootsSystem = client.RootsSystem
	// RootsAppend aliases client.RootsAppend.
	RootsAppend = client.RootsAppend
	// RootsReplace aliases client.RootsReplace.
	RootsReplace = client.RootsReplace
)

var _ client.Reporter = (*TestReport)(nil)

// Verbose reports whether live step lines are emitted during execution.
func (r *TestReport) Verbose() bool {
	return r != nil && r.verbose
}

// AuthenticationResult records TLS and SMTP authentication evidence.
func (r *TestReport) AuthenticationResult(result AuthenticationResult) {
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
		for _, key := range [...]string{reportUser, reportSPN, reportCredentialSource} {
			r.values[key] = "Not applicable (certificate authentication; no Kerberos)"
		}
	}
}
