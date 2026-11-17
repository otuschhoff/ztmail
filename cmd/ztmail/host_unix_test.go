//go:build linux || darwin

package main

import (
	"errors"
	"io"
	"strings"
	"testing"
)

const resolverTestDomain = "resolver-proof.example.test"

type resolverConfigFile struct {
	io.Reader
	closeErr error
	closes   int
}

func (f *resolverConfigFile) Close() error {
	f.closes++
	return f.closeErr
}

func TestReadPlatformDomainSyntaxAndLastSuffix(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"search-list", "search " + resolverTestDomain + " other.test\n", resolverTestDomain},
		{"last-directive", "search old.test\ndomain " + resolverTestDomain + "\n", resolverTestDomain},
		{"comments", "# domain ignore.test\n domain " + resolverTestDomain + " ; comment\n", resolverTestDomain},
		{"semicolon before hash", "domain " + resolverTestDomain + "; ignored # also ignored\n", resolverTestDomain},
		{"hash before semicolon", "domain " + resolverTestDomain + "# ignored ; also ignored\n", resolverTestDomain},
		{"missing-suffix", "nameserver 192.0.2.53\nsearch\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := &resolverConfigFile{Reader: strings.NewReader(tc.input), closeErr: nil, closes: 0}
			domain, err := readPlatformDomain(file)
			if domain != tc.want || (err != nil) != (tc.want == "") || file.closes != 1 {
				t.Fatalf("resolver domain=%q, error=%v, closes=%d", domain, err, file.closes)
			}
		})
	}
}

func TestReadPlatformDomainPreservesCloseFailure(t *testing.T) {
	cause := errors.New("resolver close failure")
	file := &resolverConfigFile{
		Reader: strings.NewReader("domain " + resolverTestDomain + "\n"), closeErr: cause, closes: 0,
	}
	domain, err := readPlatformDomain(file)
	if !errors.Is(err, cause) || domain != "" || file.closes != 1 {
		t.Fatalf("close failure returned success-shaped suffix: %q, %v, closes=%d", domain, err, file.closes)
	}
}

func TestReadPlatformDomainPreservesScanAndCloseFailures(t *testing.T) {
	readErr, closeErr := errors.New("resolver read failure"), errors.New("independent resolver close failure")
	file := &resolverConfigFile{Reader: inputErrorReader{err: readErr}, closeErr: closeErr, closes: 0}
	domain, err := readPlatformDomain(file)
	if !errors.Is(err, readErr) || !errors.Is(err, closeErr) || domain != "" || file.closes != 1 {
		t.Fatalf("resolver read/close causes lost: %q, %v, closes=%d", domain, err, file.closes)
	}
}
