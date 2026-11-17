package mail

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSMTPLogOutcome(t *testing.T) {
	privateCause := errors.New("private peer reply and credentials")
	for _, tc := range []struct {
		name, outcome, level string
		probe, accepted      bool
		err                  error
	}{
		{name: "accepted", outcome: "accepted", level: "INFO", accepted: true},
		{name: "probe", outcome: "probe_succeeded", level: "INFO", probe: true},
		{name: "completed", outcome: "completed", level: "INFO"},
		{name: "accepted-with-error", outcome: "accepted_with_error", level: "WARN", accepted: true, err: privateCause},
		{name: "failed", outcome: "failed", level: "DEBUG", err: privateCause},
		{name: "uncertain", outcome: "uncertain", level: "WARN", err: errors.Join(ErrDeliveryUncertain, privateCause)},
		{
			name: "accepted-output-failed", outcome: "accepted_output_failed", level: "WARN", accepted: true,
			err: errors.Join(ErrAcceptedOutput, privateCause),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			logger := smtpLogger(options{
				logger: slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})),
				relay:  "relay.example.test", port: 25, tlsMode: tlsRequired, testMode: tc.probe,
				from: "private-sender@example.test",
			})
			logSMTPOutcome(t.Context(), logger, time.Now(), tc.probe, tc.accepted, tc.err)
			var record struct {
				Message   string `json:"msg"`
				Level     string `json:"level"`
				Outcome   string `json:"outcome"`
				Component string `json:"component"`
				Auth      string `json:"auth"`
				Accepted  bool   `json:"accepted"`
				Probe     bool   `json:"probe"`
				Duration  int64  `json:"duration"`
			}
			if err := json.Unmarshal(output.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
			if record.Message != "SMTP operation finished" || record.Level != tc.level || record.Outcome != tc.outcome ||
				record.Accepted != tc.accepted || record.Probe != tc.probe || record.Component != "smtp" ||
				record.Auth != string(AuthGSSAPI) || record.Duration < 0 {
				t.Fatalf("unexpected outcome: %+v", record)
			}
			if strings.Contains(output.String(), privateCause.Error()) || strings.Contains(output.String(), "private-sender") {
				t.Fatal("log contained error/identity data")
			}
		})
	}
}

func TestSMTPLoggerConcurrentScopes(t *testing.T) {
	var output bytes.Buffer
	base := slog.New(slog.NewJSONHandler(&output, nil))
	var group sync.WaitGroup
	for _, relay := range []string{"first.example.test", "second.example.test"} {
		group.Go(func() {
			logger := smtpLogger(options{logger: base, relay: relay, auth: AuthMTLS})
			logSMTPOutcome(t.Context(), logger, time.Now(), false, true, nil)
		})
	}
	group.Wait()
	decoder := json.NewDecoder(&output)
	seen := make(map[string]bool)
	for decoder.More() {
		var record struct {
			Relay string `json:"relay"`
			Auth  string `json:"auth"`
		}
		if err := decoder.Decode(&record); err != nil {
			t.Fatal(err)
		}
		if record.Auth != string(AuthMTLS) || seen[record.Relay] {
			t.Fatalf("scope contamination: %+v", record)
		}
		seen[record.Relay] = true
	}
	if !seen["first.example.test"] || !seen["second.example.test"] {
		t.Fatalf("missing concurrent scopes: %v", seen)
	}
	if smtpLogger(options{}).Enabled(t.Context(), slog.LevelError) {
		t.Fatal("nil logger must discard operational output")
	}
}
