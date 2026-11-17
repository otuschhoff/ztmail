package mail

import (
	"strings"
	"testing"
)

func TestDNSNameOutputAndErrors(t *testing.T) {
	const labelLimit = 63
	const nameLimit = 253
	const invalidName = "expected a DNS hostname, not an IP address or empty name"
	const invalidLabel = "invalid DNS label"
	const invalidCharacters = "DNS names must contain ASCII letters, digits, dots, or hyphens"
	label := strings.Repeat("a", labelLimit)
	labelWithDot := "a."
	maximumName := strings.Repeat(labelWithDot, nameLimit/len(labelWithDot)) + "a"
	for _, tc := range []struct {
		name, input, want, failure string
	}{
		{"case and trailing dot", "HOST.Example.", "host.example", ""},
		{"single label", "single-label", "single-label", ""},
		{"maximum label", label + ".test", label + ".test", ""},
		{"maximum name", maximumName, maximumName, ""},
		{"long name", maximumName + "a", "", invalidName},
		{"empty name", "", "", invalidName},
		{"root name", ".", "", invalidName},
		{"IPv4", "198.51.100.27", "", invalidName},
		{"IPv6", "2001:db8::10", "", invalidName},
		{"empty label", "host..test", "", invalidLabel},
		{"multiple trailing dots", "host.test..", "", invalidLabel},
		{"leading hyphen", "-host.test", "", invalidLabel},
		{"trailing hyphen", "host-.test", "", invalidLabel},
		{"long label", label + "a.test", "", invalidLabel},
		{"underscore", "host_name.test", "", invalidCharacters},
		{"non-ASCII", "h\xc3\xb6st.test", "", invalidCharacters},
		{"NUL", "host\x00.test", "", invalidCharacters},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DNSName(tc.input)
			if got != tc.want || (err == nil) != (tc.failure == "") {
				t.Fatalf("DNSName(%q)=%q, %v; want %q, %q", tc.input, got, err, tc.want, tc.failure)
			}
			if err != nil && err.Error() != tc.failure {
				t.Fatalf("DNSName(%q) error=%q, want %q", tc.input, err, tc.failure)
			}
		})
	}
}
