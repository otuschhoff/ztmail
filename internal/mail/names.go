package mail

import "github.com/otuschhoff/adbind/ad/dns"

// DNSName normalizes an ASCII DNS hostname to lowercase without its final dot,
// rejecting IP literals, empty names and invalid or oversized labels.
func DNSName(s string) (string, error) {
	return dns.NormalizeHostname(s) //nolint:wrapcheck // Preserve dns.NormalizeHostname validation diagnostics.
}
