package ztmail

import (
	"errors"
	"io"
	"net"
	"testing"
)

func closeLibraryFixture(t testing.TB, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("fixture cleanup: %v", err)
	}
}
