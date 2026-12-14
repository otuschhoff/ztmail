package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adcli"
	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/ztmail/internal/mail"
)

func TestCommandLoggerLevels(t *testing.T) {
	for _, tc := range []struct {
		name string
		want []string
	}{
		{name: "off"},
		{name: "debug", want: []string{"DEBUG", "INFO", "WARN", "ERROR"}},
		{name: "info", want: []string{"INFO", "WARN", "ERROR"}},
		{name: "warn", want: []string{"WARN", "ERROR"}},
		{name: "error", want: []string{"ERROR"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			logger, err := adcli.NewLogger(tc.name, "json", &output)
			if err != nil {
				t.Fatal(err)
			}
			if logger != nil {
				for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
					logger.LogAttrs(t.Context(), level, "fixture event", slog.Bool("success", true))
				}
			}
			var got []string
			decoder := json.NewDecoder(&output)
			for decoder.More() {
				var record struct {
					Level   string `json:"level"`
					Message string `json:"msg"`
					Success bool   `json:"success"`
				}
				if err := decoder.Decode(&record); err != nil {
					t.Fatal(err)
				}
				if record.Message != "fixture event" || !record.Success {
					t.Fatalf("malformed log record: %+v", record)
				}
				got = append(got, record.Level)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("levels=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestCommandLoggingFlagValidationBeforeWork(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "level", args: []string{"--log-level=loud"}},
		{name: "numeric-level", args: []string{"--log-level=5"}},
		{name: "format-even-when-off", args: []string{"--log-format=xml"}},
		{name: "empty-level", args: []string{"--log-level="}},
		{name: "empty-format", args: []string{"--log-format="}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCommandHarness(t)
			err := h.execute(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), "--log-") || len(h.events) != 0 {
				t.Fatalf("err=%v events=%v", err, h.events)
			}
		})
	}
}

func TestCommandLoggingIsolation(t *testing.T) {
	for _, mode := range []string{"default", "off", "text", "json", "password", "broken-writer"} {
		t.Run(mode, func(t *testing.T) {
			isolatedSenderConfig(t)
			h := newCommandHarness(t)
			var output bytes.Buffer
			var diagnosticOutput io.Writer = &output
			args := []string{"--domain=corp.example", "--from=sender@corp.example", "recipient@corp.example"}
			switch mode {
			case "off":
				args = append([]string{"--log-level=off", "--log-format=json"}, args...)
			case "text":
				args = append([]string{"--log-level=debug"}, args...)
			case "json", "password", "broken-writer":
				args = append([]string{"--log-level=debug", "--log-format=json"}, args...)
			}
			if mode == "password" {
				h.sourceErr = errors.New("private credential failure")
				args = append([]string{"--password-prompt"}, args...)
			}
			if mode == "broken-writer" {
				diagnosticOutput = credentialStageWriter{err: errors.New("optional log sink failed")}
			}
			enabled := mode != "default" && mode != "off"
			attempt := h.deps.attemptAD
			h.deps.attemptAD = func(ctx context.Context, o operationOptions, settings adclient.ADOptions) (*adSession, error) {
				if (o.logger != nil) != enabled || settings.Hooks.Logger != o.logger ||
					(settings.Credentials.Hooks.Logger != nil) != enabled ||
					(settings.Discovery.Hooks.Logger != nil) != enabled ||
					settings.Credentials.Hooks.Component() != "kerberos" ||
					settings.Discovery.Hooks.Component() != "discovery" {
					t.Error("logger was not propagated to the SDK hooks")
				}
				settings.Hooks.Completed(ctx, "fixture", time.Now(), h.sourceErr)
				return attempt(ctx, o, settings)
			}
			deliveries := 0
			h.inspect = func(_ context.Context, o operationOptions, _ []string, _ []byte) {
				deliveries++
				if (o.logger != nil) != enabled {
					t.Error("delivery lost logger selection")
				}
			}
			cmd := newCommandWithDependencies(h.deps)
			cmd.SetArgs(args)
			cmd.SetIn(&stageReader{h: h})
			cmd.SetOut(io.Discard)
			cmd.SetErr(diagnosticOutput)
			if err := cmd.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			if deliveries != 1 || h.releases != 1 || h.closes != 1 {
				t.Fatalf("delivery/ownership changed: deliveries=%d events=%v", deliveries, h.events)
			}
			if mode == "broken-writer" {
				return
			}
			logs := output.String()
			if !enabled && logs != "" {
				t.Fatalf("logging was not opt-in: %q", logs)
			}
			if enabled && !strings.Contains(logs, "AD SDK operation completed") {
				t.Fatalf("SDK operational log missing: %q", logs)
			}
			for _, secret := range []string{"synthetic-secret", "private credential failure", "alice@CORP.EXAMPLE", "body"} {
				if strings.Contains(logs, secret) {
					t.Fatalf("operational log leaked %q", secret)
				}
			}
			if mode == "json" || mode == "password" {
				decoder := json.NewDecoder(strings.NewReader(logs))
				for decoder.More() {
					var record map[string]json.RawMessage
					if err := decoder.Decode(&record); err != nil {
						t.Fatalf("non-JSON operational output: %v", err)
					}
				}
			}
		})
	}
}

func TestCommandDeliveryForwardsLogger(t *testing.T) {
	var output bytes.Buffer
	logger, err := adcli.NewLogger("debug", "json", &output)
	if err != nil {
		t.Fatal(err)
	}

	err = deliver(t.Context(), operationOptions{
		commandFlags: commandFlags{authMethod: authGSSAPI, tlsMode: tlsOff, timeout: time.Second},
		logger:       logger,
	}, nil, nil, nil, io.Discard)
	if err == nil || !strings.Contains(output.String(), "SMTP operation started") ||
		!strings.Contains(output.String(), `"outcome":"failed"`) {
		t.Fatalf("missing transport logger: err=%v logs=%q", err, &output)
	}
}

func TestCommandLoggingRetainsRequiredOutputFailures(t *testing.T) {
	isolatedSenderConfig(t)
	h := newCommandHarness(t)
	cause := errors.New("required report output failed")
	cmd := newCommandWithDependencies(h.deps)
	cmd.SetArgs([]string{"--test", "--verbose", "--log-level=debug", "--domain=corp.example"})
	cmd.SetIn(&stageReader{h: h})
	cmd.SetOut(io.Discard)
	cmd.SetErr(credentialStageWriter{failAt: "Message submission", err: cause})
	err := cmd.ExecuteContext(t.Context())
	if !errors.Is(err, cause) || !errors.Is(err, mail.ErrOutputFailed) || len(h.events) != 0 {
		t.Fatalf("required output did not stop external work: err=%v events=%v", err, h.events)
	}
}

func TestCommandLogsAndLiveReportsShareOutput(t *testing.T) {
	isolatedSenderConfig(t)
	h := newCommandHarness(t)
	attempt := h.deps.attemptAD
	h.deps.attemptAD = func(ctx context.Context, o operationOptions, settings adclient.ADOptions) (*adSession, error) {
		var workers sync.WaitGroup
		for range 4 {
			workers.Go(func() {
				for range 100 {
					settings.Hooks.Completed(ctx, "fixture", time.Now(), nil)
					o.report.Line("INFO", "Fixture", "safe concurrent metadata")
				}
			})
		}
		workers.Wait()
		return attempt(ctx, o, settings)
	}
	var output bytes.Buffer
	cmd := newCommandWithDependencies(h.deps)
	cmd.SetArgs([]string{"--test", "--verbose", "--log-level=debug", "--log-format=json", "--domain=corp.example"})
	cmd.SetIn(&stageReader{h: h})
	cmd.SetOut(io.Discard)
	cmd.SetErr(&output)
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.Count(output.String(), "AD SDK operation completed") != 400 ||
		strings.Count(output.String(), "safe concurrent metadata") != 400 {
		t.Fatal("concurrent logging/report output was lost or corrupted")
	}
}
