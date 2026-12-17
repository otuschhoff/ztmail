package mail

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type blockingSMTPClose struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
	cause   error
}

func (c *blockingSMTPClose) Close() error {
	c.calls.Add(1)
	close(c.entered)
	<-c.release
	return c.cause
}

func TestSMTPConnectionWaitsForCancellationClose(t *testing.T) {
	var raw blockingSMTPClose
	raw.entered, raw.release, raw.cause = make(chan struct{}), make(chan struct{}), errors.New("owned close")
	release := sync.OnceFunc(func() { close(raw.release) })
	var conn smtpConnection
	conn.Conn = &raw
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = conn.Close()
	}()
	defer func() { release(); <-closed }()
	<-raw.entered
	finished := make(chan error, 1)
	go func() { finished <- conn.Close() }()
	// sync.Once waiters are not durably blocked for testing/synctest.
	select {
	case err := <-finished:
		t.Fatalf("deferred cleanup returned before cancellation's transport close: %v", err)
	case <-time.After(time.Millisecond):
	}
	release()
	if err := <-finished; !errors.Is(err, raw.cause) || raw.calls.Load() != 1 {
		t.Fatalf("close result or single ownership lost: %v; calls=%d", err, raw.calls.Load())
	}
}

func TestSMTPCloseErrorsPreserveIndependentCauses(t *testing.T) {
	raw, protocol := errors.New("raw close"), errors.New("TLS close")
	wrapped := errors.Join(net.ErrClosed, protocol)
	for _, tc := range []struct {
		name        string
		client, raw error
		want        []error
	}{
		{"none", nil, nil, nil},
		{"repeat-tls", net.ErrClosed, nil, nil},
		{"client-only", protocol, nil, []error{protocol}},
		{"repeat-with-raw", net.ErrClosed, raw, []error{raw}},
		{"raw", nil, raw, []error{raw}},
		{"shared", raw, raw, []error{raw}},
		{"independent", protocol, raw, []error{protocol, raw}},
		{"client-wraps-raw", errors.Join(raw, protocol), raw, []error{raw, protocol}},
		{"raw-wraps-client", raw, errors.Join(raw, protocol), []error{raw, protocol}},
		{"wrapped-closed", wrapped, raw, []error{net.ErrClosed, protocol, raw}},
		{"real-closed", net.ErrClosed, wrapped, []error{net.ErrClosed, protocol}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := smtpCloseErrors(tc.client, tc.raw)
			if len(tc.want) == 0 && got != nil {
				t.Fatalf("synthetic repeat close became an error: %v", got)
			}
			for _, cause := range tc.want {
				if !errors.Is(got, cause) {
					t.Errorf("lost %v: %v", cause, got)
				}
			}
		})
	}
}
