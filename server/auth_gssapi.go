package server

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

const maxGSSAPISteps = 8

// GSSAPISession owns one server-side Kerberos/GSSAPI mutual-authentication and
// RFC 4752 SASL security-layer negotiation.
type GSSAPISession interface {
	// Accept processes one client GSSAPI token and returns the server reply
	// token (if any) and whether the GSSAPI context is established.
	Accept(token []byte) (reply []byte, established bool, err error)
	// NegotiateSASL processes the client's RFC 4752 SASL security-layer token,
	// returning the server's reply token (if any) and the verified Kerberos
	// principal and realm.
	NegotiateSASL(input []byte) (output []byte, principal, realm string, err error)
	// Close releases resources held by the session.
	Close() error
}

// GSSAPIAcceptor creates per-connection server-side GSSAPI authentication
// sessions, optionally bound to the active TLS connection state.
type GSSAPIAcceptor interface {
	NewSession(ctx context.Context, tlsState *tls.ConnectionState) (GSSAPISession, error)
}

// KeytabGSSAPIAcceptor adapts [kerberos.Acceptor] to [GSSAPIAcceptor] for
// turnkey keytab-backed SMTP AUTH GSSAPI verification. Call Close when done.
type KeytabGSSAPIAcceptor struct {
	acceptor *kerberos.Acceptor
}

// NewKeytabGSSAPIAcceptor loads a private service keytab via
// [kerberos.NewAcceptor] and returns a [GSSAPIAcceptor].
func NewKeytabGSSAPIAcceptor(opts kerberos.AcceptorOptions) (*KeytabGSSAPIAcceptor, error) {
	acc, err := kerberos.NewAcceptor(opts)
	if err != nil {
		return nil, fmt.Errorf("create keytab GSSAPI acceptor: %w", err)
	}
	return &KeytabGSSAPIAcceptor{acceptor: acc}, nil
}

// NewSession creates a per-connection [GSSAPISession] backed by the service keytab.
//
//nolint:ireturn // Implements GSSAPIAcceptor.
func (k *KeytabGSSAPIAcceptor) NewSession(ctx context.Context, tlsState *tls.ConnectionState) (GSSAPISession, error) {
	sess, err := k.acceptor.NewSession(ctx, tlsState)
	if err != nil {
		return nil, fmt.Errorf("start keytab GSSAPI session: %w", err)
	}
	return sess, nil
}

// Close erases the loaded service keytab material.
func (k *KeytabGSSAPIAcceptor) Close() error {
	if k == nil || k.acceptor == nil {
		return nil
	}
	return k.acceptor.Close() //nolint:wrapcheck // Preserve acceptor cleanup errors unchanged.
}

// GSSAPIConfig configures SMTP AUTH GSSAPI verification on [Server].
type GSSAPIConfig struct {
	// Acceptor verifies incoming GSSAPI tokens and negotiates SASL.
	Acceptor GSSAPIAcceptor
	// AllowedRealms optionally restricts accepted Kerberos realms (case-insensitive).
	AllowedRealms []string
	// AllowedPrincipals optionally restricts accepted principals (case-insensitive).
	AllowedPrincipals []string
}

type gssapiAuthenticator struct {
	acceptor          GSSAPIAcceptor
	allowedRealms     map[string]struct{}
	allowedPrincipals map[string]struct{}
}

func compileGSSAPI(cfg *GSSAPIConfig) (*gssapiAuthenticator, error) {
	if cfg == nil {
		return nil, nil
	}
	if cfg.Acceptor == nil {
		return nil, errors.New("GSSAPI authentication requires a non-nil Acceptor")
	}
	realms := make(map[string]struct{}, len(cfg.AllowedRealms))
	for i, r := range cfg.AllowedRealms {
		trimmed := strings.ToUpper(strings.TrimSpace(r))
		if trimmed == "" {
			return nil, fmt.Errorf("GSSAPI AllowedRealms[%d] must not be empty", i)
		}
		realms[trimmed] = struct{}{}
	}
	principals := make(map[string]struct{}, len(cfg.AllowedPrincipals))
	for i, p := range cfg.AllowedPrincipals {
		trimmed := strings.ToLower(strings.TrimSpace(p))
		if trimmed == "" {
			return nil, fmt.Errorf("GSSAPI AllowedPrincipals[%d] must not be empty", i)
		}
		principals[trimmed] = struct{}{}
	}
	return &gssapiAuthenticator{
		acceptor:          cfg.Acceptor,
		allowedRealms:     realms,
		allowedPrincipals: principals,
	}, nil
}

func (a *gssapiAuthenticator) authorize(principal, realm string) error {
	if strings.TrimSpace(principal) == "" {
		return errors.New("GSSAPI acceptor returned an empty principal")
	}
	if len(a.allowedRealms) > 0 {
		if _, ok := a.allowedRealms[strings.ToUpper(strings.TrimSpace(realm))]; !ok {
			return fmt.Errorf("kerberos realm %q is not allowed", realm)
		}
	}
	if len(a.allowedPrincipals) > 0 {
		if _, ok := a.allowedPrincipals[strings.ToLower(strings.TrimSpace(principal))]; !ok {
			return fmt.Errorf("kerberos principal %q is not allowed", principal)
		}
	}
	return nil
}

func (s *smtpSession) handleAuthGSSAPI(initialArg string) error {
	if s.server.gssapi == nil {
		return s.writeLine("504 5.5.4 AUTH GSSAPI is not enabled")
	}
	if !s.tlsActive && !s.server.allowGSSAPIWithoutTLS {
		return s.writeLine("538 5.7.11 Encryption required for requested authentication mechanism")
	}
	var tlsState *tls.ConnectionState
	if s.tlsActive {
		cp := s.tlsState
		tlsState = &cp
	}
	gss, err := s.server.gssapi.acceptor.NewSession(s.ctx, tlsState)
	if err != nil {
		s.logAuthFailure(AuthGSSAPI, "new_session_failed")
		return s.writeLine("454 4.7.0 Temporary authentication failure")
	}
	defer func() { _ = gss.Close() }()

	token, err := s.readInitialAuthToken(initialArg)
	if err != nil {
		return err
	}
	return s.completeGSSAPIExchange(gss, token, tlsState)
}

func (s *smtpSession) readInitialAuthToken(initialArg string) ([]byte, error) {
	if initialArg == "" {
		if err := s.writeLine("334 "); err != nil {
			return nil, err
		}
		return s.readBase64Line()
	}
	if initialArg == "=" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(initialArg)
	if err != nil {
		_ = s.writeLine("501 5.5.2 Invalid base64 initial response")
		return nil, errInvalidAuthResponse
	}
	return decoded, nil
}

var errInvalidAuthResponse = errors.New("invalid SMTP AUTH response")

func (s *smtpSession) completeGSSAPIExchange(
	gss GSSAPISession,
	token []byte,
	tlsState *tls.ConnectionState,
) error {
	for step := range maxGSSAPISteps {
		reply, established, err := gss.Accept(token)
		if err != nil {
			s.logAuthFailure(AuthGSSAPI, "credentials_invalid")
			return s.writeLine("535 5.7.8 Authentication credentials invalid")
		}
		if established {
			return s.finishGSSAPISASL(gss, reply, tlsState)
		}
		if step == maxGSSAPISteps-1 {
			s.logAuthFailure(AuthGSSAPI, "step_limit_exceeded")
			return s.writeLine("535 5.7.8 Authentication exchange exceeded step limit")
		}
		if writeErr := s.writeLine("334 " + base64.StdEncoding.EncodeToString(reply)); writeErr != nil {
			return writeErr
		}
		token, err = s.readBase64Line()
		if err != nil {
			return err
		}
	}
	s.logAuthFailure(AuthGSSAPI, "exchange_failed")
	return s.writeLine("535 5.7.8 Authentication failed")
}

func (s *smtpSession) finishGSSAPISASL(
	gss GSSAPISession,
	serverChallenge []byte,
	tlsState *tls.ConnectionState,
) error {
	if err := s.writeLine("334 " + base64.StdEncoding.EncodeToString(serverChallenge)); err != nil {
		return err
	}
	clientToken, err := s.readBase64Line()
	if err != nil {
		return err
	}
	// If the client sent an empty continuation after receiving the mutual-auth
	// AP-REP, prompt for the RFC 4752 SASL security-layer token.
	outToken, principal, realm, err := gss.NegotiateSASL(clientToken)
	if err != nil {
		s.logAuthFailure(AuthGSSAPI, "sasl_negotiation_failed")
		return s.writeLine("535 5.7.8 SASL negotiation failed")
	}
	if len(outToken) > 0 {
		if writeErr := s.writeLine("334 " + base64.StdEncoding.EncodeToString(outToken)); writeErr != nil {
			return writeErr
		}
		finalToken, readErr := s.readBase64Line()
		if readErr != nil {
			return readErr
		}
		_, principal, realm, err = gss.NegotiateSASL(finalToken)
		if err != nil {
			s.logAuthFailure(AuthGSSAPI, "sasl_negotiation_failed")
			return s.writeLine("535 5.7.8 SASL negotiation failed")
		}
	}
	if err := s.server.gssapi.authorize(principal, realm); err != nil {
		s.logAuthFailure(AuthGSSAPI, "not_authorized")
		return s.writeLine("535 5.7.8 Authentication not authorized")
	}
	s.identity = Identity{
		Method:    AuthGSSAPI,
		Principal: principal,
		Realm:     realm,
		PeerAddr:  s.peer,
		TLS:       tlsState,
	}
	s.mtlsPending = nil
	s.matchedIPRule = nil
	return s.writeLine("235 2.7.0 Authentication successful")
}

func (s *smtpSession) readBase64Line() ([]byte, error) {
	line, err := s.readLine()
	if err != nil {
		return nil, err
	}
	if line == "*" {
		_ = s.writeLine("501 5.7.0 Authentication canceled")
		return nil, errInvalidAuthResponse
	}
	if line == "" || line == "=" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(line)
	if err != nil {
		_ = s.writeLine("501 5.5.2 Invalid base64 encoding")
		return nil, errInvalidAuthResponse
	}
	return decoded, nil
}

func parsePeerAddr(raw string) netip.AddrPort {
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.AddrPort{}
	}
	return ap
}
