package mail

import (
	"errors"
	"net"
	"sync"
)

const smtpConnectionCleanup = "SMTP connection cleanup"

// smtpConnection gives cancellation, net/smtp and deferred cleanup one close
// owner. Every Close waits for and returns the original transport close result.
type smtpConnection struct {
	net.Conn
	once sync.Once
	err  error
}

func (c *smtpConnection) Close() error {
	c.close()
	return c.err
}

func (c *smtpConnection) close() {
	c.once.Do(func() { c.err = c.Conn.Close() })
}

func smtpCloseErrors(client, raw error) error {
	// Only the bare sentinel is TLS's repeated-Close result. Wrapped/joined
	// errors may carry an independent failure and must not be discarded.
	if client == net.ErrClosed { //nolint:errorlint // Wrapped or joined close failures must remain visible.
		return raw
	}
	if raw == nil || errors.Is(client, raw) {
		return client
	}
	if errors.Is(raw, client) {
		return raw
	}
	return errors.Join(client, raw)
}
