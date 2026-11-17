package mail

import (
	"errors"
	"io"
	"net"
	"testing"
)

func closeMailTest(tb testing.TB, closer io.Closer) {
	tb.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		tb.Errorf("close mail fixture: %v", err)
	}
}
