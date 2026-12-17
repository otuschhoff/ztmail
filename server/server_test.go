package server_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/adbind/ad/kerberos"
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

func TestServerSecurityHardeningAndStructuredLogging(t *testing.T) {
	t.Parallel()
	pki := newTestPKI(t)

	// 1. STARTTLS plaintext pipelining is rejected.
	t.Run("starttls-pipelining-rejected", func(t *testing.T) {
		t.Parallel()
		port := startTestServer(t, server.Config{
			Hostname:          "mail.example.test",
			TLSMode:           server.TLSRequired,
			ServerCertificate: pki.serverCert,
			Handler:           &captureHandler{},
			Auth: server.AuthPolicy{
				IPAllowlist: []server.IPRule{{
					Name:     "local",
					Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				}},
			},
		})
		conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		rd := bufio.NewReader(conn)
		if _, err = rd.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(conn, "STARTTLS\r\nMAIL FROM:<injected@example.test>\r\n"); err != nil {
			t.Fatal(err)
		}
		reply, err := rd.ReadString('\n')
		if err != nil || !strings.HasPrefix(reply, "501") {
			t.Fatalf("expected 501 for STARTTLS pipelining, got (%q, %v)", reply, err)
		}
	})

	// 2. Strict CRLF dot-terminator (bare .\n does not terminate DATA), nested MAIL,
	// mid-transaction AUTH, and structured slog logging without leaking body.
	t.Run("strict-crlf-state-machine-and-logging", func(t *testing.T) {
		t.Parallel()
		var logBuf bytes.Buffer
		var logMu sync.Mutex
		safeWriter := &lockedBuffer{mu: &logMu, buf: &logBuf}
		logger := slog.New(slog.NewJSONHandler(safeWriter, &slog.HandlerOptions{Level: slog.LevelDebug}))
		handler := &captureHandler{}
		port := startTestServer(t, server.Config{
			Hostname: "mail.example.test",
			TLSMode:  server.TLSOptional,
			Handler:  handler,
			Logger:   logger,
			Auth: server.AuthPolicy{
				IPAllowlist: []server.IPRule{{
					Name:     "local",
					Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				}},
			},
		})
		conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		rd := bufio.NewReader(conn)
		readResp := func() string {
			t.Helper()
			line, readErr := rd.ReadString('\n')
			if readErr != nil {
				t.Fatalf("read response: %v", readErr)
			}
			return line
		}
		_ = readResp() // 220
		_, _ = io.WriteString(conn, "HELO client.example.test\r\n")
		_ = readResp() // 250
		_, _ = io.WriteString(conn, "MAIL FROM:<a@example.test>\r\n")
		_ = readResp() // 250
		// Nested MAIL without RSET -> 503.
		_, _ = io.WriteString(conn, "MAIL FROM:<b@example.test>\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "503") {
			t.Fatalf("expected 503 for nested MAIL, got %q", resp)
		}
		// Mid-transaction AUTH -> 503.
		_, _ = io.WriteString(conn, "AUTH EXTERNAL =\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "503") {
			t.Fatalf("expected 503 for mid-transaction AUTH, got %q", resp)
		}
		_, _ = io.WriteString(conn, "RCPT TO:<bob@example.test>\r\n")
		_ = readResp() // 250
		_, _ = io.WriteString(conn, "DATA\r\n")
		_ = readResp() // 354
		// Bare ".\n" must NOT terminate DATA; only ".\r\n" terminates it.
		_, _ = io.WriteString(conn, "Subject: smuggle\r\n\r\nline1\n.\nsecret-body-marker\r\n.\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "250") {
			t.Fatalf("expected 250 after CRLF dot terminator, got %q", resp)
		}
		_, _ = io.WriteString(conn, "QUIT\r\n")
		_ = readResp()

		msgs := handler.messages()
		if len(msgs) != 1 || !bytes.Contains(msgs[0].Data, []byte("secret-body-marker")) {
			t.Fatalf("bare LF dot prematurely terminated DATA: %+v", msgs)
		}
		logMu.Lock()
		logged := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logged, "SMTP message processed") || strings.Contains(logged, "secret-body-marker") {
			t.Fatalf("unexpected structured log output: %s", logged)
		}
	})

	// 3. Shutdown(nil) returns error without panicking, and NewKeytabGSSAPIAcceptor fails closed.
	srv, err := server.New(server.Config{
		Hostname: "mail.example.test",
		TLSMode:  server.TLSOptional,
		Handler:  &captureHandler{},
		Auth: server.AuthPolicy{
			IPAllowlist: []server.IPRule{{
				Name:     "local",
				Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var nilCtx context.Context
	if shutErr := srv.Shutdown(nilCtx); shutErr == nil {
		t.Fatal("expected Shutdown(nil) to return error")
	}
	if _, accErr := server.NewKeytabGSSAPIAcceptor(kerberos.AcceptorOptions{}); accErr == nil {
		t.Fatal("expected empty keytab path to fail NewKeytabGSSAPIAcceptor")
	}
	var nilAcc *server.KeytabGSSAPIAcceptor
	if closeErr := nilAcc.Close(); closeErr != nil {
		t.Fatalf("nil KeytabGSSAPIAcceptor.Close() = %v", closeErr)
	}
	if _, sessErr := nilAcc.NewSession(t.Context(), nil); sessErr == nil {
		t.Fatal("expected nil KeytabGSSAPIAcceptor.NewSession to return error")
	}
	var zeroAcc server.KeytabGSSAPIAcceptor
	if _, sessErr := zeroAcc.NewSession(t.Context(), nil); sessErr == nil {
		t.Fatal("expected zero KeytabGSSAPIAcceptor.NewSession to return error")
	}
	if _, badDomainErr := server.New(server.Config{
		TLSMode: server.TLSOptional,
		Handler: &captureHandler{},
		Auth: server.AuthPolicy{
			IPAllowlist: []server.IPRule{{
				Name:                 "bad-domain",
				Prefixes:             []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				AllowedSenderDomains: []string{"exa mple.com"},
			}},
		},
	}); badDomainErr == nil {
		t.Fatal("expected invalid AllowedSenderDomains entry to fail closed")
	}
}

func TestServerReviewFixes(t *testing.T) {
	t.Parallel()

	// 1. Fail-closed on empty/whitespace GSSAPI AllowedRealms or AllowedPrincipals.
	for _, cfg := range []*server.GSSAPIConfig{
		{Acceptor: &fakeGSSAcceptor{principal: "a@B", realm: "B"}, AllowedRealms: []string{"  "}},
		{Acceptor: &fakeGSSAcceptor{principal: "a@B", realm: "B"}, AllowedPrincipals: []string{""}},
	} {
		if _, err := server.New(server.Config{
			TLSMode: server.TLSOptional,
			Handler: &captureHandler{},
			Auth:    server.AuthPolicy{GSSAPI: cfg, AllowGSSAPIWithoutTLS: true},
		}); err == nil {
			t.Fatalf("expected empty GSSAPI allowlist entry to fail closed: %+v", cfg)
		}
	}

	// 2. ESMTP MAIL FROM params (SIZE=, BODY=, trailing garbage), RCPT trailing garbage,
	//    re-AUTH rejection, AUTH failure logging, and DATA line-too-long logging.
	t.Run("params_reauth_and_logging", func(t *testing.T) {
		var logMu sync.Mutex
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&lockedBuffer{mu: &logMu, buf: &logBuf}, nil))
		handler := &captureHandler{}
		acc := &fakeGSSAcceptor{principal: "alice@CORP.TEST", realm: "CORP.TEST"}
		port := startTestServer(t, server.Config{
			Hostname:        "mail.example.test",
			TLSMode:         server.TLSOptional,
			Handler:         handler,
			MaxMessageBytes: 128 << 10,
			Logger:          logger,
			Auth: server.AuthPolicy{
				GSSAPI:                &server.GSSAPIConfig{Acceptor: acc},
				AllowGSSAPIWithoutTLS: true,
			},
		})

		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(port), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		readResp := func() string {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				t.Fatalf("read response: %v", rErr)
			}
			return line
		}
		readEHLO := func() {
			for {
				line := readResp()
				if len(line) >= 4 && line[3] == ' ' {
					return
				}
			}
		}

		_ = readResp() // 220
		_, _ = io.WriteString(conn, "EHLO client.example.test\r\n")
		readEHLO()

		// Trigger an AUTH failure and verify structured logging.
		_, _ = io.WriteString(conn, "AUTH GSSAPI "+base64.StdEncoding.EncodeToString([]byte("secret-token"))+"\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "535") {
			t.Fatalf("expected 535 for failed GSSAPI auth, got %q", resp)
		}

		// Complete valid GSSAPI auth.
		_, _ = io.WriteString(conn, "AUTH GSSAPI "+base64.StdEncoding.EncodeToString([]byte("AP-REQ"))+"\r\n")
		_ = readResp() // 334
		_, _ = io.WriteString(conn, base64.StdEncoding.EncodeToString([]byte("SASL-OK"))+"\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "235") {
			t.Fatalf("expected 235 after GSSAPI auth, got %q", resp)
		}

		// Re-AUTH on already authenticated session -> 503.
		_, _ = io.WriteString(conn, "AUTH GSSAPI =\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "503") {
			t.Fatalf("expected 503 for re-AUTH, got %q", resp)
		}

		// MAIL FROM with SIZE > MaxMessageBytes -> 552.
		_, _ = io.WriteString(conn, "MAIL FROM:<a@example.test> SIZE=200000\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "552") {
			t.Fatalf("expected 552 for oversized SIZE=, got %q", resp)
		}
		// Malformed trailing garbage on MAIL FROM -> 501.
		for _, badMail := range []string{
			"MAIL FROM:<a@example.test><b@example.test>\r\n",
			"MAIL FROM:<a@example.test> SIZE=notanumber\r\n",
			"MAIL FROM:<a@example.test> BODY=BOGUS\r\n",
			"MAIL FROM:<a@example.test> UNKNOWN=1\r\n",
		} {
			_, _ = io.WriteString(conn, badMail)
			if resp := readResp(); !strings.HasPrefix(resp, "501") {
				t.Fatalf("expected 501 for %q, got %q", badMail, resp)
			}
		}

		// Valid SIZE= and BODY=8BITMIME -> 250.
		_, _ = io.WriteString(conn, "MAIL FROM:<a@example.test> SIZE=128 BODY=8BITMIME\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "250") {
			t.Fatalf("expected 250 for valid MAIL params, got %q", resp)
		}
		// Trailing garbage on RCPT TO -> 501.
		_, _ = io.WriteString(conn, "RCPT TO:<bob@example.test> GARBAGE\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "501") {
			t.Fatalf("expected 501 for RCPT trailing garbage, got %q", resp)
		}
		_, _ = io.WriteString(conn, "RCPT TO:<bob@example.test>\r\n")
		_ = readResp() // 250
		_, _ = io.WriteString(conn, "DATA\r\n")
		_ = readResp() // 354
		// Overlong DATA line (> 64 KiB) -> 500 and logged as rejected_line_too_long.
		_, _ = io.WriteString(conn, strings.Repeat("x", (64<<10)+10)+"\r\n.\r\n")
		if resp := readResp(); !strings.HasPrefix(resp, "500") {
			t.Fatalf("expected 500 for overlong DATA line, got %q", resp)
		}

		logMu.Lock()
		logged := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logged, "SMTP authentication failed") || strings.Contains(logged, "secret-token") {
			t.Fatalf("expected sanitized auth failure log, got: %s", logged)
		}
		if !strings.Contains(logged, "rejected_line_too_long") {
			t.Fatalf("expected rejected_line_too_long in structured log, got: %s", logged)
		}
	})

	// 3. SessionTimeout clamps DATA read deadline even when ReadTimeout is much longer.
	t.Run("session_timeout_clamps_data_read", func(t *testing.T) {
		port := startTestServer(t, server.Config{
			Hostname:       "mail.example.test",
			TLSMode:        server.TLSOptional,
			Handler:        &captureHandler{},
			ReadTimeout:    10 * time.Second,
			SessionTimeout: 150 * time.Millisecond,
			Auth: server.AuthPolicy{
				IPAllowlist: []server.IPRule{{
					Name:     "local",
					Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				}},
			},
		})

		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(port), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		_, _ = br.ReadString('\n') // 220
		_, _ = io.WriteString(conn, "HELO slow.example.test\r\n")
		_, _ = br.ReadString('\n') // 250
		_, _ = io.WriteString(conn, "MAIL FROM:<a@example.test>\r\n")
		_, _ = br.ReadString('\n') // 250
		_, _ = io.WriteString(conn, "RCPT TO:<b@example.test>\r\n")
		_, _ = br.ReadString('\n') // 250
		_, _ = io.WriteString(conn, "DATA\r\n")
		_, _ = br.ReadString('\n') // 354

		// Stall during DATA without sending terminator; server must close at SessionTimeout (~150ms), not ReadTimeout (10s).
		start := time.Now()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, readErr := br.ReadString('\n')
		elapsed := time.Since(start)
		if readErr == nil || elapsed > time.Second {
			t.Fatalf("expected DATA stall to terminate near SessionTimeout, elapsed=%v err=%v", elapsed, readErr)
		}
	})

	// 4. Serve(ctx, nil) fails closed, EHLO/HELO rejects control chars/spaces/overlong domains,
	//    and Serve(ctx) cancellation wakes blocked idle sessions immediately.
	t.Run("serve_nil_helo_validation_and_cancel", func(t *testing.T) {
		srv, err := server.New(server.Config{
			Hostname:    "mail.example.test",
			TLSMode:     server.TLSOptional,
			Handler:     &captureHandler{},
			ReadTimeout: 10 * time.Second,
			Auth: server.AuthPolicy{
				IPAllowlist: []server.IPRule{{
					Name:     "local",
					Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
				}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if serveErr := srv.Serve(t.Context(), nil); serveErr == nil {
			t.Fatal("expected Serve(ctx, nil) to fail closed")
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		serveCtx, cancelServe := context.WithCancel(t.Context())
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(serveCtx, ln) }()
		defer func() {
			cancelServe()
			_ = srv.Shutdown(context.Background())
			if serveErr := <-serveDone; serveErr != nil {
				t.Errorf("Serve returned unexpected error: %v", serveErr)
			}
		}()

		conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		_, _ = br.ReadString('\n') // 220

		for _, badHelo := range []string{
			"EHLO bad host\r\n",
			"HELO bad\x00host\r\n",
			"EHLO " + strings.Repeat("a", 256) + "\r\n",
		} {
			_, _ = io.WriteString(conn, badHelo)
			if resp, rErr := br.ReadString('\n'); rErr != nil || !strings.HasPrefix(resp, "501") {
				t.Fatalf("expected 501 for %q, got (%q, %v)", badHelo, resp, rErr)
			}
		}

		// Cancel Serve context while session is idle in readLine (ReadTimeout is 10s).
		start := time.Now()
		cancelServe()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		resp, readErr := br.ReadString('\n')
		elapsed := time.Since(start)
		if (readErr == nil && !strings.HasPrefix(resp, "421")) || elapsed > time.Second {
			t.Fatalf("expected Serve cancellation to interrupt idle session quickly, elapsed=%v resp=%q err=%v", elapsed, resp, readErr)
		}
	})
}

type lockedBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func itoa(n int) string {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(n)).String()[len("127.0.0.1:"):] //nolint:gosec // Test listener port is always in 1..65535.
}
