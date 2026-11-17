//go:build linux || darwin

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

func platformHostname() (string, error) {
	return os.Hostname() //nolint:wrapcheck // discoverHost owns hostname lookup context; this platform adapter preserves the OS cause.
}

func platformDomain() (string, error) {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return "", err //nolint:wrapcheck // Preserve the resolver configuration PathError, including its filename and operation.
	}
	return readPlatformDomain(f)
}

//nolint:nonamedreturns // Deferred Close clears the domain and joins cleanup failures into the result.
func readPlatformDomain(f io.ReadCloser) (domain string, err error) {
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			domain = ""
			err = errors.Join(err, fmt.Errorf("close resolver configuration: %w", closeErr))
		}
	}()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		line, _, _ = strings.Cut(line, ";")
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "search" || fields[0] == "domain") {
			domain = fields[1]
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return "", scanErr //nolint:wrapcheck // Preserve the reader error while the deferred Close joins any independent cleanup cause.
	}
	if domain == "" {
		return "", errors.New("no DNS search/domain suffix in /etc/resolv.conf")
	}
	return domain, nil
}
