// Package server implements a hardened, fail-closed SMTP receiving and
// submission server library supporting mTLS, mTLS + SASL EXTERNAL, GSSAPI
// (Kerberos), and explicit IP/CIDR allowlist authentication.
package server

import (
	"context"
	"time"
)

// ReceivedMessage is an authenticated, bounded RFC 5322 message accepted by
// [Server] and passed to [Handler.Deliver].
type ReceivedMessage struct {
	Identity   Identity
	HELO       string
	From       string
	Recipients []string
	Data       []byte
	ReceivedAt time.Time
}

// Handler processes authenticated messages accepted by [Server]. Returning a
// non-nil error causes the server to reject the DATA command with a 451
// temporary failure response.
type Handler interface {
	Deliver(ctx context.Context, msg ReceivedMessage) error
}

// HandlerFunc adapts an ordinary function to [Handler].
type HandlerFunc func(ctx context.Context, msg ReceivedMessage) error

// Deliver calls f(ctx, msg).
func (f HandlerFunc) Deliver(ctx context.Context, msg ReceivedMessage) error {
	return f(ctx, msg)
}
