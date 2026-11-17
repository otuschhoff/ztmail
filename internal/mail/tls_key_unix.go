//go:build !windows

package mail

import (
	"os"
	"syscall"
)

func openClientKey(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec,wrapcheck // Operator-selected key path; the caller adds context while preserving the original open error.
}
