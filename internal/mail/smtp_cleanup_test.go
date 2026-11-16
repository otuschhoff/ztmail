package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	cleanupTLSOff      = "off"
	cleanupTLSImplicit = "implicit"
	cleanupTLSRequired = "required"
	cleanupTLSRelay    = "relay.example.test"
)

type smtpCloseCounter struct {
	net.Conn
	calls atomic.Int32
	cause error
}

func (c *smtpCloseCounter) Close() error {
	c.calls.Add(1)
	return errors.Join(c.Conn.Close(), c.cause)
}

func cleanupSMTPOptions(conn net.Conn) options {
	var o options
	o.relay, o.hello, o.from = "cleanup-relay.example.test", "cleanup-host.example.test", "cleanup@example.test"
	o.tlsMode, o.timeout = cleanupTLSOff, time.Second
	o.dial = func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	return o
}

func cleanupSMTPBackend() *fakeBackend {
	var security fakeSecurity
	security.offer = []byte{1, 0, 0, 0}
	var backend fakeBackend
	backend.security = &security
	backend.address = netip.MustParseAddr("192.0.2.7")
	return &backend
}

func TestSMTPConnectionCleanupRetainsGreetingAndCloseErrors(t *testing.T) {
	client, server := net.Pipe()
	var conn smtpCloseCounter
	conn.Conn, conn.cause = client, errors.New("greeting cleanup cause")
	peer := make(chan error, 1)
	go func() {
		_, writeErr := io.WriteString(server, "554 fixture rejects greeting\r\n")
		peer <- errors.Join(writeErr, server.Close())
	}()
	err := deliver(t.Context(), cleanupSMTPOptions(&conn), nil, nil, cleanupSMTPBackend(), io.Discard)
	if err == nil {
		t.Fatal("rejected greeting was not returned")
	}
	if !errors.Is(err, conn.cause) || !strings.Contains(err.Error(), "554") || conn.calls.Load() != 1 {
		t.Errorf("greeting and single cleanup ownership lost: %v; closes=%d", err, conn.calls.Load())
	}
	if peerErr := <-peer; peerErr != nil {
		t.Fatal(peerErr)
	}
}

func TestSMTPConnectionCleanupRetainsCancellationCause(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	var conn smtpCloseCounter
	conn.Conn, conn.cause = client, errors.New("canceled cleanup cause")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	o := cleanupSMTPOptions(&conn)
	o.dial = func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return &conn, nil
	}
	err := deliver(ctx, o, nil, nil, cleanupSMTPBackend(), io.Discard)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, conn.cause) || conn.calls.Load() != 1 {
		t.Fatalf("cancellation/cleanup lost: %v; closes=%d", err, conn.calls.Load())
	}
}

func runCleanupSMTPSubmission(t *testing.T, quitFailure bool, log io.Writer) (error, *smtpCloseCounter) {
	t.Helper()
	client, server := net.Pipe()
	var conn smtpCloseCounter
	conn.Conn, conn.cause = client, errors.New("submission cleanup cause")
	peer := make(chan smtpResult, 1)
	go func() { peer <- serveSMTP(server, false, quitFailure) }()
	err := deliver(t.Context(), cleanupSMTPOptions(&conn), []string{"cleanup-to@example.test"},
		[]byte("Subject: cleanup\r\n\r\nbody\r\n"), cleanupSMTPBackend(), log)
	result := <-peer
	if result.err != nil || result.message == "" {
		t.Fatalf("fixture failed before acceptance: %v; message=%q", result.err, result.message)
	}
	if conn.calls.Load() != 1 {
		t.Errorf("underlying SMTP transport closed %d times", conn.calls.Load())
	}
	return err, &conn
}

func TestSMTPConnectionCleanupAfterAcceptanceWarnsOnce(t *testing.T) {
	var output bytes.Buffer
	err, conn := runCleanupSMTPSubmission(t, false, &output)
	if err != nil || strings.Count(output.String(), conn.cause.Error()) != 1 {
		t.Fatalf("known acceptance must warn once without retry error: %v; output=%q", err, output.String())
	}
}

func TestSMTPConnectionCleanupAcceptedOutputFailure(t *testing.T) {
	cause := errors.New("connection cleanup output cause")
	var writer outputFailureWriter
	writer.match, writer.cause = smtpConnectionCleanup, cause
	err, conn := runCleanupSMTPSubmission(t, true, writer)
	if !errors.Is(err, ErrAcceptedOutput) || !errors.Is(err, cause) || !errors.Is(err, conn.cause) {
		t.Fatalf("accepted cleanup/output causes lost: %v", err)
	}
	if errors.Is(err, ErrDeliveryUncertain) || errors.Is(err, ErrRelayUnavailable) {
		t.Fatalf("known acceptance became retryable/uncertain: %v", err)
	}
}

func TestSMTPConnectionCleanupTLSClosesTransportOnce(t *testing.T) {
	for _, mode := range []string{cleanupTLSImplicit, cleanupTLSRequired} {
		t.Run(mode, func(t *testing.T) {
			fixture := newCertificateSMTPFixture(t)
			fixture.server.ClientAuth = tls.NoClientCert
			client, server := net.Pipe()
			var conn smtpCloseCounter
			conn.Conn, conn.cause = client, errors.New("TLS transport close cause")
			o := cleanupSMTPOptions(&conn)
			o.relay, o.tlsMode = cleanupTLSRelay, mode
			o.serverTrust.Mode, o.serverTrust.Certificates = RootsReplace, [][]byte{fixture.ca.Raw}
			peer := make(chan smtpResult, 1)
			go func() {
				if mode == cleanupTLSImplicit {
					peer <- serveSMTP(tls.Server(server, fixture.server), false, false)
				} else {
					peer <- serveSMTPWithTLS(server, false, false, fixture.server)
				}
			}()
			var output bytes.Buffer
			message := []byte("Subject: TLS cleanup\r\n\r\nbody\r\n")
			err := deliver(t.Context(), o, []string{"tls-cleanup-to@example.test"}, message, cleanupSMTPBackend(), &output)
			result := <-peer
			if err != nil || result.err != nil || result.message == "" {
				t.Fatalf("TLS fixture did not retain known acceptance: err=%v peer=%v", err, result.err)
			}
			if conn.calls.Load() != 1 || strings.Count(output.String(), conn.cause.Error()) != 1 {
				t.Fatalf("TLS cleanup lost single ownership/warning: closes=%d output=%q", conn.calls.Load(), &output)
			}
		})
	}
}

func TestSMTPConnectionCleanupNoEmailTestFails(t *testing.T) {
	client, server := net.Pipe()
	var conn smtpCloseCounter
	conn.Conn, conn.cause = client, errors.New("no-email transport cleanup")
	o := cleanupSMTPOptions(&conn)
	o.testMode = true
	peer := make(chan smtpResult, 1)
	go func() { peer <- serveSMTP(server, false, false) }()
	err := deliver(t.Context(), o, nil, nil, cleanupSMTPBackend(), io.Discard)
	assertNoEmailCommands(t, <-peer)
	if !errors.Is(err, conn.cause) || conn.calls.Load() != 1 {
		t.Fatalf("no-email check hid transport cleanup failure: %v; closes=%d", err, conn.calls.Load())
	}
	if errors.Is(err, ErrAcceptedOutput) || errors.Is(err, ErrDeliveryUncertain) {
		t.Fatalf("no-email check acquired delivery classification: %v", err)
	}
}

func TestSMTPConnectionCleanupPreservesUnconfirmedDATA(t *testing.T) {
	client, server := net.Pipe()
	var conn smtpCloseCounter
	conn.Conn, conn.cause = client, errors.New("unconfirmed DATA transport cleanup")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reached, release := make(chan struct{}), make(chan struct{})
	peer := make(chan error, 1)
	var fixture certificateSMTPFixture
	go func() {
		peer <- cancellationSMTPPeer(server, fixture, cleanupTLSOff, "DATA-response", reached, release)
	}()
	defer func() {
		cancel()
		close(release)
		if err := <-peer; err != nil {
			t.Error(err)
		}
	}()
	finished := make(chan error, 1)
	go func() {
		finished <- deliver(ctx, cleanupSMTPOptions(&conn), []string{"uncertain-cleanup@example.test"},
			nil, cleanupSMTPBackend(), io.Discard)
	}()
	select {
	case <-reached:
		cancel()
	case err := <-finished:
		t.Fatalf("fixture failed before DATA response: %v", err)
	case <-time.After(time.Second):
		cancel()
		deliveryErr := <-finished
		t.Fatalf("DATA response boundary not reached: %v", deliveryErr)
	}
	err := <-finished
	if !errors.Is(err, ErrDeliveryUncertain) || !errors.Is(err, context.Canceled) || !errors.Is(err, conn.cause) {
		t.Fatalf("uncertainty/cancellation/cleanup causes lost: %v", err)
	}
	if errors.Is(err, ErrAcceptedOutput) || conn.calls.Load() != 1 {
		t.Fatalf("unconfirmed DATA became accepted or closed repeatedly: %v; closes=%d", err, conn.calls.Load())
	}
}

func TestSMTPSecurityCleanupAfterAcceptanceDoesNotChangeOutcome(t *testing.T) {
	client, server := net.Pipe()
	var conn smtpCloseCounter
	conn.Conn = client
	backend := cleanupSMTPBackend()
	cause := errors.New("accepted security context cleanup")
	backend.security.closeErr = cause
	peer := make(chan smtpResult, 1)
	go func() { peer <- serveSMTP(server, false, false) }()
	var output bytes.Buffer
	err := deliver(t.Context(), cleanupSMTPOptions(&conn), []string{"security-cleanup@example.test"},
		[]byte("Subject: security-cleanup\r\n\r\nbody\r\n"), backend, &output)
	result := <-peer
	if result.err != nil || result.message == "" {
		t.Fatalf("fixture failed before acceptance: %v; message=%q", result.err, result.message)
	}
	if err != nil || strings.Count(output.String(), cause.Error()) != 1 {
		t.Fatalf("security cleanup changed known acceptance: %v; output=%q", err, output.String())
	}
	if backend.security.closed != 1 || conn.calls.Load() != 1 {
		t.Fatalf("repeated cleanup: security=%d transport=%d", backend.security.closed, conn.calls.Load())
	}
}
