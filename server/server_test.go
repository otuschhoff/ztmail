package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/ztmail/client"
	"github.com/otuschhoff/ztmail/server"
)

type testPKI struct {
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	serverCert *tls.Certificate
	clientCert *tls.Certificate
	clientLeaf *x509.Certificate
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ztmail Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "mail.example.test"},
		DNSNames:     []string{"mail.example.test", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCert := &tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(3),
		Subject:        pkix.Name{CommonName: "mailer-client"},
		EmailAddresses: []string{"alice@example.test"},
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       now.Add(24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	clientLeaf, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	clientCert := &tls.Certificate{Certificate: [][]byte{clientDER}, PrivateKey: clientKey, Leaf: clientLeaf}

	return testPKI{
		caCert:     caCert,
		caKey:      caKey,
		serverCert: serverCert,
		clientCert: clientCert,
		clientLeaf: clientLeaf,
	}
}

type loopbackResolver struct{}

func (loopbackResolver) LookupHost(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

type captureHandler struct {
	mu   sync.Mutex
	msgs []server.ReceivedMessage
	err  error
}

func (h *captureHandler) Deliver(_ context.Context, msg server.ReceivedMessage) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil {
		return h.err
	}
	h.msgs = append(h.msgs, msg)
	return nil
}

func (h *captureHandler) messages() []server.ReceivedMessage {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]server.ReceivedMessage(nil), h.msgs...)
}

func startTestServer(t *testing.T, cfg server.Config) int {
	t.Helper()
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener addr %T", ln.Addr())
	}
	serveCtx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(serveCtx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
		if serveErr := <-done; serveErr != nil {
			t.Errorf("server.Serve returned error: %v", serveErr)
		}
	})
	return tcpAddr.Port
}

func TestServerConfigValidationFailClosed(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	handler := server.HandlerFunc(func(context.Context, server.ReceivedMessage) error { return nil })

	if _, err := server.New(server.Config{}); err == nil {
		t.Fatal("expected missing Handler to fail")
	}
	if _, err := server.New(server.Config{Handler: handler, ServerCertificate: pki.serverCert}); err == nil {
		t.Fatal("expected zero auth mechanisms to fail closed")
	}
	if _, err := server.New(server.Config{
		Handler: handler,
		TLSMode: server.TLSRequired,
		Auth:    server.AuthPolicy{IPAllowlist: []server.IPRule{{Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}}},
	}); err == nil {
		t.Fatal("expected TLSRequired without ServerCertificate to fail")
	}
	if _, err := server.New(server.Config{
		Handler:           handler,
		ServerCertificate: pki.serverCert,
		Auth:              server.AuthPolicy{IPAllowlist: []server.IPRule{{Name: "empty"}}},
	}); err == nil {
		t.Fatal("expected IP rule without prefixes to fail")
	}
	if _, err := server.New(server.Config{
		Handler:           handler,
		ServerCertificate: pki.serverCert,
		Auth:              server.AuthPolicy{GSSAPI: &server.GSSAPIConfig{}},
	}); err == nil {
		t.Fatal("expected GSSAPI without Acceptor to fail")
	}
}

func TestClientServerMTLSAndExternalEndToEnd(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)

	for _, tc := range []struct {
		name         string
		serverTLS    server.TLSMode
		clientTLS    client.TLSMode
		requireExt   bool
		clientAuth   client.AuthMode
		wantMethod   server.AuthMethod
		wantAccepted bool
	}{
		{"starttls-mtls", server.TLSRequired, client.TLSRequired, false, client.AuthMTLS, server.AuthMTLS, true},
		{"implicit-mtls", server.TLSImplicit, client.TLSImplicit, false, client.AuthMTLS, server.AuthMTLS, true},
		{"starttls-mtls-external", server.TLSRequired, client.TLSRequired, true, client.AuthMTLSExternal, server.AuthMTLSExternal, true},
		{"require-external-rejects-plain-mtls", server.TLSRequired, client.TLSRequired, true, client.AuthMTLS, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := &captureHandler{}
			port := startTestServer(t, server.Config{
				Hostname:          "mail.example.test",
				TLSMode:           tc.serverTLS,
				ServerCertificate: pki.serverCert,
				Handler:           handler,
				Auth: server.AuthPolicy{
					MTLS: &server.MTLSConfig{
						ClientTrust: adtls.ServerTrust{
							Mode:         adtls.RootsReplace,
							Certificates: [][]byte{pki.caCert.Raw},
						},
						RequireExternalAuth: tc.requireExt,
					},
				},
			})

			body := []byte("From: <alice@example.test>\r\nTo: <bob@example.test>\r\nSubject: mTLS e2e\r\n\r\nHello\r\n.dotline\r\n")
			err := client.Deliver(t.Context(), client.Config{
				Relay:             "mail.example.test",
				Hello:             "client.example.test",
				Port:              port,
				Timeout:           5 * time.Second,
				TLSMode:           string(tc.clientTLS),
				Auth:              tc.clientAuth,
				ClientCertificate: pki.clientCert,
				ServerTrust: client.ServerTrust{
					Mode:         client.RootsReplace,
					Certificates: [][]byte{pki.caCert.Raw},
				},
				From: "alice@example.test",
			}, []string{"bob@example.test"}, body, loopbackResolver{}, io.Discard)

			if (err == nil) != tc.wantAccepted {
				t.Fatalf("Deliver err=%v, wantAccepted=%v", err, tc.wantAccepted)
			}
			if !tc.wantAccepted {
				return
			}
			msgs := handler.messages()
			if len(msgs) != 1 {
				t.Fatalf("expected 1 delivered message, got %d", len(msgs))
			}
			got := msgs[0]
			if got.Identity.Method != tc.wantMethod || got.Identity.Principal != "alice@example.test" ||
				got.From != "alice@example.test" || len(got.Recipients) != 1 || got.Recipients[0] != "bob@example.test" {
				t.Fatalf("unexpected received message metadata: %+v", got)
			}
			if !bytes.Contains(got.Data, []byte(".dotline")) || bytes.Contains(got.Data, []byte("..dotline")) {
				t.Fatalf("dot-unstuffing failed: %q", string(got.Data))
			}
		})
	}
}

func TestServerMTLSDeniedCASelectorRejected(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	handler := &captureHandler{}
	caDigest := sha256.Sum256(pki.caCert.Raw)

	port := startTestServer(t, server.Config{
		Hostname:          "mail.example.test",
		TLSMode:           server.TLSRequired,
		ServerCertificate: pki.serverCert,
		Handler:           handler,
		Auth: server.AuthPolicy{
			MTLS: &server.MTLSConfig{
				ClientTrust: adtls.ServerTrust{
					Mode:         adtls.RootsReplace,
					Certificates: [][]byte{pki.caCert.Raw},
					Deny:         []adtls.CASelector{{Kind: adtls.CACertificateSHA256, Digest: caDigest}},
				},
			},
		},
	})

	err := client.Deliver(t.Context(), client.Config{
		Relay:             "mail.example.test",
		Hello:             "client.example.test",
		Port:              port,
		Timeout:           5 * time.Second,
		TLSMode:           string(client.TLSRequired),
		Auth:              client.AuthMTLS,
		ClientCertificate: pki.clientCert,
		ServerTrust: client.ServerTrust{
			Mode:         client.RootsReplace,
			Certificates: [][]byte{pki.caCert.Raw},
		},
		From: "alice@example.test",
	}, []string{"bob@example.test"}, []byte("Subject: denied\r\n\r\nbody\r\n"), loopbackResolver{}, io.Discard)
	if err == nil || len(handler.messages()) != 0 {
		t.Fatalf("expected denied client CA to fail delivery, err=%v msgs=%d", err, len(handler.messages()))
	}
}

type fakeGSSClientBackend struct {
	loopbackResolver
}

//nolint:ireturn // Implements client.Backend for test fixture.
func (fakeGSSClientBackend) NewSecurityContext(context.Context, string, *tls.ConnectionState) (client.SecurityContext, error) {
	return &fakeClientSecCtx{}, nil
}

type fakeClientSecCtx struct{}

func (*fakeClientSecCtx) Start() ([]byte, error)            { return []byte("AP-REQ"), nil }
func (*fakeClientSecCtx) Step([]byte) ([]byte, bool, error) { return nil, true, nil }
func (*fakeClientSecCtx) Negotiate([]byte) ([]byte, error)  { return []byte("SASL-OK"), nil }
func (*fakeClientSecCtx) Close() error                      { return nil }

type fakeGSSAcceptor struct {
	principal string
	realm     string
	sawTLS    bool
}

//nolint:ireturn // Implements server.GSSAPIAcceptor for test fixture.
func (a *fakeGSSAcceptor) NewSession(_ context.Context, tlsState *tls.ConnectionState) (server.GSSAPISession, error) {
	a.sawTLS = tlsState != nil && tlsState.HandshakeComplete
	return &fakeServerGSSSession{principal: a.principal, realm: a.realm}, nil
}

type fakeServerGSSSession struct {
	principal string
	realm     string
	saslStep  int
}

func (*fakeServerGSSSession) Accept(token []byte) ([]byte, bool, error) {
	if string(token) != "AP-REQ" {
		return nil, false, errors.New("bad AP-REQ")
	}
	return []byte("AP-REP"), true, nil
}

func (s *fakeServerGSSSession) NegotiateSASL(input []byte) ([]byte, string, string, error) {
	s.saslStep++
	if s.saslStep == 1 && len(input) == 0 {
		return []byte("SASL-CHALLENGE"), "", "", nil
	}
	if string(input) != "SASL-OK" {
		return nil, "", "", errors.New("bad SASL token")
	}
	return nil, s.principal, s.realm, nil
}

func (*fakeServerGSSSession) Close() error { return nil }

func TestClientServerGSSAPIEndToEnd(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)
	handler := &captureHandler{}
	acceptor := &fakeGSSAcceptor{principal: "alice@EXAMPLE.TEST", realm: "EXAMPLE.TEST"}

	port := startTestServer(t, server.Config{
		Hostname:          "mail.example.test",
		TLSMode:           server.TLSRequired,
		ServerCertificate: pki.serverCert,
		Handler:           handler,
		Auth: server.AuthPolicy{
			GSSAPI: &server.GSSAPIConfig{
				Acceptor:      acceptor,
				AllowedRealms: []string{"EXAMPLE.TEST"},
			},
		},
	})

	err := client.Deliver(t.Context(), client.Config{
		Relay:   "mail.example.test",
		Hello:   "client.example.test",
		SPN:     "smtp/mail.example.test",
		Port:    port,
		Timeout: 5 * time.Second,
		TLSMode: string(client.TLSRequired),
		Auth:    client.AuthGSSAPI,
		ServerTrust: client.ServerTrust{
			Mode:         client.RootsReplace,
			Certificates: [][]byte{pki.caCert.Raw},
		},
		From: "alice@example.test",
	}, []string{"bob@example.test"}, []byte("Subject: GSSAPI e2e\r\n\r\nhello\r\n"), fakeGSSClientBackend{}, io.Discard)
	if err != nil {
		t.Fatalf("GSSAPI Deliver failed: %v", err)
	}
	msgs := handler.messages()
	if len(msgs) != 1 || msgs[0].Identity.Method != server.AuthGSSAPI ||
		msgs[0].Identity.Principal != "alice@EXAMPLE.TEST" || msgs[0].Identity.Realm != "EXAMPLE.TEST" || !acceptor.sawTLS {
		t.Fatalf("unexpected GSSAPI delivery: msgs=%+v sawTLS=%v", msgs, acceptor.sawTLS)
	}
}

func TestServerIPAllowlistAndLimits(t *testing.T) {
	t.Parallel()
	handler := &captureHandler{}
	port := startTestServer(t, server.Config{
		Hostname:        "mail.example.test",
		TLSMode:         server.TLSOptional,
		Handler:         handler,
		MaxMessageBytes: 64,
		MaxRecipients:   1,
		Auth: server.AuthPolicy{
			IPAllowlist: []server.IPRule{{
				Name:                 "local-app",
				Prefixes:             []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				AllowedSenderDomains: []string{"example.test"},
			}},
		},
	})

	// Allowed IP + allowed sender domain succeeds.
	c, err := smtp.Dial(net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err = c.Hello("app.example.test"); err != nil {
		t.Fatal(err)
	}
	// Disallowed sender domain rejected with 550.
	if err = c.Mail("intruder@other.test"); err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("expected 550 for disallowed sender domain, got %v", err)
	}
	// Allowed sender domain succeeds.
	if err = c.Mail("svc@example.test"); err != nil {
		t.Fatal(err)
	}
	if err = c.Rcpt("bob@example.test"); err != nil {
		t.Fatal(err)
	}
	// Second recipient hits MaxRecipients=1 (452).
	if err = c.Rcpt("carol@example.test"); err == nil || !strings.Contains(err.Error(), "452") {
		t.Fatalf("expected 452 for MaxRecipients, got %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte("Subject: ok\r\n\r\nhi\r\n")); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}

	// Oversized message rejected with 552.
	if err = c.Mail("svc@example.test"); err != nil {
		t.Fatal(err)
	}
	if err = c.Rcpt("bob@example.test"); err != nil {
		t.Fatal(err)
	}
	w, err = c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte(strings.Repeat("A", 128) + "\r\n")); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err == nil || !strings.Contains(err.Error(), "552") {
		t.Fatalf("expected 552 for oversized message, got %v", err)
	}
	_ = c.Quit()

	msgs := handler.messages()
	if len(msgs) != 1 || msgs[0].Identity.Method != server.AuthIPAllowlist || msgs[0].Identity.MatchedRule != "local-app" {
		t.Fatalf("unexpected IP allowlist delivery: %+v", msgs)
	}
}

func TestServerRejectsUnauthenticatedNonAllowlistedIP(t *testing.T) {
	t.Parallel()
	handler := &captureHandler{}
	port := startTestServer(t, server.Config{
		Hostname: "mail.example.test",
		TLSMode:  server.TLSOptional,
		Handler:  handler,
		Auth: server.AuthPolicy{
			IPAllowlist: []server.IPRule{{
				Name:     "non-loopback",
				Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
			}},
		},
	})

	c, err := smtp.Dial(net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err = c.Hello("untrusted.test"); err != nil {
		t.Fatal(err)
	}
	if err = c.Mail("alice@example.test"); err == nil || !strings.Contains(err.Error(), "530") {
		t.Fatalf("expected 530 Authentication required, got %v", err)
	}
}

func itoa(n int) string {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(n)).String()[len("127.0.0.1:"):] //nolint:gosec // Test listener port is always in 1..65535.
}
