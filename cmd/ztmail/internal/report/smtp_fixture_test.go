package report

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/ztmail/client"
)

func closeMailTest(t testing.TB, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close test resource: %v", err)
	}
}

func smtpTCPPort(tb testing.TB, listener net.Listener) int {
	tb.Helper()
	tcp, ok := listener.Addr().(*net.TCPAddr)
	if !ok || tcp == nil {
		tb.Fatalf("SMTP fixture requires a non-nil TCP address, got %T", listener.Addr())
	}
	return tcp.Port
}

type smtpResult struct {
	commands []string
	message  string
	err      error
}

type fakeSecurity struct {
	offer                    []byte
	wrapped                  []byte
	fail                     bool
	closed                   int
	closeErr                 error
	metadata                 kerberos.TicketMetadata
	metadataCalls            int
	metadataAfterNegotiation bool
}

func (*fakeSecurity) Start() ([]byte, error) { return []byte("request"), nil }
func (*fakeSecurity) Step(input []byte) ([]byte, bool, error) {
	if !bytes.Equal(input, []byte("reply")) {
		return nil, false, errors.New("bad mutual-auth reply")
	}
	return nil, true, nil
}

func (f *fakeSecurity) Negotiate([]byte) ([]byte, error) {
	if f.fail {
		return nil, errors.New("bad signature")
	}
	f.wrapped = []byte{1, 0, 0, 0}
	return []byte("signed-selection"), nil
}

func (f *fakeSecurity) Close() error { f.closed++; return f.closeErr }

func (f *fakeSecurity) TicketMetadata() kerberos.TicketMetadata {
	f.metadataCalls++
	f.metadataAfterNegotiation = len(f.wrapped) > 0
	return f.metadata
}

type fakeBackend struct {
	security *fakeSecurity
	address  netip.Addr
}

func (f *fakeBackend) LookupHost(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{f.address}, nil
}

//nolint:ireturn // Implements client.Backend for test fixture.
func (f *fakeBackend) NewSecurityContext(context.Context, string, *tls.ConnectionState) (client.SecurityContext, error) {
	return f.security, nil
}

type certificateResolver struct {
	address netip.Addr
}

func (r certificateResolver) LookupHost(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{r.address}, nil
}

type certificateSMTPFixture struct {
	client *tls.Certificate
	ca     *x509.Certificate
	server *tls.Config
}

func issueFixtureCert(t testing.TB, tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newCertificateSMTPFixture(t testing.TB) certificateSMTPFixture {
	t.Helper()
	now := time.Now()
	ca, key := issueFixtureCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SMTP fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	srv, srvKey := issueFixtureCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{"relay.example.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, key)
	cliCert, cliKey := issueFixtureCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "SMTP fixture client"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, key)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return certificateSMTPFixture{
		client: &tls.Certificate{Certificate: [][]byte{cliCert.Raw}, PrivateKey: cliKey, Leaf: cliCert},
		ca:     ca,
		server: &tls.Config{
			MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
			Certificates: []tls.Certificate{{Certificate: [][]byte{srv.Raw, ca.Raw}, PrivateKey: srvKey}},
		},
	}
}

func serveSMTP(conn net.Conn, failRcpt, failQuit bool) smtpResult {
	var result smtpResult
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	tp := textproto.NewConn(conn)
	reply := func(line string) bool {
		result.err = tp.PrintfLine("%s", line)
		return result.err == nil
	}
	if !reply("220 relay.corp.example") {
		return result
	}
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return result
		}
		result.commands = append(result.commands, line)
		switch {
		case strings.HasPrefix(line, "EHLO "):
			if !reply("250-relay.corp.example\r\n250 AUTH GSSAPI") {
				return result
			}
		case strings.HasPrefix(line, "AUTH GSSAPI"):
			if !reply("334 " + base64.StdEncoding.EncodeToString([]byte("reply"))) {
				return result
			}
			if _, err := tp.ReadLine(); err != nil {
				return result
			}
			if !reply("334 " + base64.StdEncoding.EncodeToString([]byte{1, 0, 0, 0})) {
				return result
			}
			token, err := tp.ReadLine()
			if err != nil || token == "*" {
				_ = reply("501 canceled")
				return result
			}
			if !reply("235 OK") {
				return result
			}
		case strings.HasPrefix(line, "MAIL FROM:"):
			if !reply("250 OK") {
				return result
			}
		case strings.HasPrefix(line, "RCPT TO:"):
			if failRcpt {
				_ = reply("550 rejected")
				return result
			}
			if !reply("250 OK") {
				return result
			}
		case line == "DATA":
			if !reply("354 go") {
				return result
			}
			body, err := tp.ReadDotBytes()
			if err != nil {
				result.err = err
				return result
			}
			result.message = string(body)
			if !reply("250 accepted") {
				return result
			}
		case line == "QUIT":
			if failQuit {
				_ = reply("421 bye failed")
				return result
			}
			_ = reply("221 bye")
			return result
		default:
			_ = reply("502 unknown")
			return result
		}
	}
}

func serveCertificateSMTP(conn net.Conn, fixture certificateSMTPFixture, implicit, external, _ bool) smtpResult {
	var result smtpResult
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if implicit {
		secure := tls.Server(conn, fixture.server)
		if err := secure.Handshake(); err != nil {
			result.err = err
			return result
		}
		conn = secure
	}
	reader := bufio.NewReader(conn)
	reply := func(value string) bool {
		_, result.err = fmt.Fprintf(conn, "%s\r\n", value)
		return result.err == nil
	}
	if !reply("220 relay.example.test") {
		return result
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return result
		}
		command := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		result.commands = append(result.commands, command)
		switch {
		case strings.HasPrefix(command, "EHLO "):
			caps := "250-relay.example.test\r\n"
			if external {
				caps += "250-AUTH EXTERNAL\r\n"
			}
			if !reply(caps + "250 SIZE 1048576") {
				return result
			}
		case command == "AUTH EXTERNAL =":
			if !reply("235 OK") {
				return result
			}
		case strings.HasPrefix(command, "MAIL FROM:"), strings.HasPrefix(command, "RCPT TO:"):
			if !reply("250 OK") {
				return result
			}
		case command == "DATA":
			if !reply("354 go") {
				return result
			}
			body, err := textproto.NewReader(reader).ReadDotBytes()
			if err != nil {
				result.err = err
				return result
			}
			result.message = string(body)
			if !reply("250 accepted") {
				return result
			}
		case command == "QUIT":
			_ = reply("221 bye")
			return result
		default:
			_ = reply("502 unknown")
			return result
		}
	}
}
