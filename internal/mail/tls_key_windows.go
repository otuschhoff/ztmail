package mail

import "os"

func openClientKey(path string) (*os.File, error) {
	return os.Open(path) //nolint:gosec,wrapcheck // Operator-selected key path; the caller adds context while preserving the original open error.
}
