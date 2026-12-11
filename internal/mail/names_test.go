package mail

import (
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/dns"
)

func TestDNSNameOutputAndErrors(t *testing.T) {
	const labelLimit = 63
	const nameLimit = 253
	label := strings.Repeat("a", labelLimit)
	labelWithDot := "a."
	maximumName := strings.Repeat(labelWithDot, nameLimit/len(labelWithDot)) + "a"
	for _, tc := range []struct {
		name, input, want string
		wantErr           bool
	}{
		{"case and trailing dot", "HOST.Example.", "host.example", false},
		{"single label", "single-label", "single-label", false},
		{"maximum label", label + ".test", label + ".test", false},
		{"maximum name", maximumName, maximumName, false},
		{"long name", maximumName + "a", "", true},
		{"empty name", "", "", true},
		{"root name", ".", "", true},
		{"IPv4", "198.51.100.27", "", true},
		{"IPv6", "2001:db8::10", "", true},
		{"empty label", "host..test", "", true},
		{"multiple trailing dots", "host.test..", "", true},
		{"leading hyphen", "-host.test", "", true},
		{"trailing hyphen", "host-.test", "", true},
		{"long label", label + "a.test", "", true},
		{"underscore", "host_name.test", "", true},
		{"non-ASCII", "h\xc3\xb6st.test", "", true},
		{"NUL", "host\x00.test", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DNSName(tc.input)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("DNSName(%q)=%q, %v; want %q, wantErr=%v", tc.input, got, err, tc.want, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, dns.ErrInvalidOptions) {
				t.Fatalf("DNSName(%q) error=%v, want dns.ErrInvalidOptions", tc.input, err)
			}
		})
	}
}
