// Package ztmail re-exports the SMTP submission client library from
// github.com/otuschhoff/ztmail/client for backwards compatibility.
// New callers should import github.com/otuschhoff/ztmail/client for sending
// mail and github.com/otuschhoff/ztmail/server for receiving mail.
package ztmail

import "github.com/otuschhoff/ztmail/client"

// ErrDeliveryUncertain means DATA was started but message acceptance could not
// be confirmed. Retrying automatically can produce duplicate messages.
var ErrDeliveryUncertain = client.ErrDeliveryUncertain

// ErrTLSFeatureUnavailable marks trust-policy features unsupported on this platform.
var ErrTLSFeatureUnavailable = client.ErrTLSFeatureUnavailable

type (
	// TLSMode selects STARTTLS, TLS from connection establishment or unencrypted SMTP.
	TLSMode = client.TLSMode
	// AuthMode selects GSSAPI, client-certificate, or SASL EXTERNAL authentication.
	AuthMode = client.AuthMode
	// RootMode selects system, appended, or replacement TLS trust roots.
	RootMode = client.RootMode
	// CASelector matches a CA certificate or public key by SHA-256 digest.
	CASelector = client.CASelector
	// CASelectorKind selects certificate or SubjectPublicKeyInfo SHA-256 matching.
	CASelectorKind = client.CASelectorKind
	// ServerTrust configures TLS roots, CA restrictions, and explicit verification exceptions.
	ServerTrust = client.ServerTrust
	// AuthenticationResult records TLS and SMTP authentication evidence, not message delivery.
	AuthenticationResult = client.AuthenticationResult
	// CertificateInfo records certificate metadata and estimated classical key strength.
	CertificateInfo = client.CertificateInfo
	// ServerVerificationInfo distinguishes issuer trust from acceptance under configured policy exceptions.
	ServerVerificationInfo = client.ServerVerificationInfo
	// Options configures a Client constructed with New.
	Options = client.Options
	// Message contains a complete RFC 5322 message for Send.
	Message = client.Message
	// Result describes the selected identity and confirmed submission outcome.
	Result = client.Result
	// Client submits RFC 5322 messages over authenticated SMTP.
	Client = client.Client
)

const (
	// TLSRequired requires STARTTLS and refuses an unencrypted submission.
	TLSRequired = client.TLSRequired
	// TLSImplicit starts TLS immediately; callers must select an appropriate port.
	TLSImplicit = client.TLSImplicit
	// TLSOff explicitly disables transport confidentiality.
	TLSOff = client.TLSOff
	// AuthGSSAPI uses Kerberos mutual authentication and GSSAPI SASL negotiation.
	AuthGSSAPI = client.AuthGSSAPI
	// AuthMTLS uses a TLS client certificate without an SMTP AUTH exchange.
	AuthMTLS = client.AuthMTLS
	// AuthMTLSExternal additionally requires SMTP AUTH EXTERNAL confirmation.
	AuthMTLSExternal = client.AuthMTLSExternal
	// RootsSystem uses the platform's system roots without custom CA certificates.
	RootsSystem = client.RootsSystem
	// RootsAppend augments system roots with configured CA certificates.
	RootsAppend = client.RootsAppend
	// RootsReplace uses only configured CA certificates.
	RootsReplace = client.RootsReplace
	// CACertificateSHA256 matches the complete DER-encoded CA certificate.
	CACertificateSHA256 = client.CACertificateSHA256
	// CASPKISHA256 matches the CA certificate's SubjectPublicKeyInfo.
	CASPKISHA256 = client.CASPKISHA256
)

// ParseCASelector parses a 32-byte hexadecimal SHA-256 digest, allowing colons.
// It rejects unknown kinds, invalid encoding and incorrect digest lengths.
func ParseCASelector(kind CASelectorKind, value string) (CASelector, error) {
	return client.ParseCASelector(kind, value) //nolint:wrapcheck // This public alias preserves the selector parser's error unchanged.
}

// New validates configuration without network I/O and returns a new Client.
func New(o Options) (*Client, error) {
	return client.New(o) //nolint:wrapcheck // This public alias preserves client.New validation errors unchanged.
}
