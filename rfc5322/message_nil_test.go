package rfc5322

import (
	"bytes"
	"testing"
)

func TestRewriteSenderNilAndFirstNewlineBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		message []byte
		wantErr bool
	}{
		{"nil", nil, true},
		{"zero-length-input", []byte{}, true},
		{"no-newline", []byte("Subject: missing separator"), true},
		{"newline-first", []byte("\nbody\n"), false},
		{"crlf-first", []byte("\r\nbody\r\n"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := bytes.Clone(tc.message)
			got, err := RewriteSender(tc.message, "nil-boundary@example.test")
			if (err != nil) != tc.wantErr || !bytes.Equal(before, tc.message) {
				t.Fatalf("boundary validity/ownership changed: %q, %v", got, err)
			}
			if err == nil && !bytes.Contains(got, []byte("From: <nil-boundary@example.test>")) {
				t.Fatalf("valid leading separator lost sender: %q", got)
			}
		})
	}
}
