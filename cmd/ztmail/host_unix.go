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

func platformHostname() (string, error) { return os.Hostname() }

func platformDomain() (string, error) {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return "", err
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
	if err := scanner.Err(); err != nil {
		return "", err
	}
	if domain == "" {
		return "", errors.New("no DNS search/domain suffix in /etc/resolv.conf")
	}
	return domain, nil
}
