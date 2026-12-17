package main

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adcli"
	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/ztmail/client"
)

type credentialStageWriter struct {
	failAt string
	err    error
}

func (w credentialStageWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.failAt) {
		return 0, w.err
	}
	return len(p), nil
}

func TestCredentialOutputFailureStopsAcquisitionAndFallback(t *testing.T) {
	writeErr, sourceErr := errors.New("required credential report failed"), errors.New("credential unavailable")
	for _, mode := range []string{"before-source", "inside-source", "not-opted-in"} {
		t.Run(mode, func(t *testing.T) {
			report := newTestReport(credentialStageWriter{failAt: "Injected", err: writeErr}, true)
			if mode != "inside-source" {
				report.Line("WARN", "Injected", "already failed")
			}
			sources, passwords := 0, 0
			_, err := chooseADCredentials(t.Context(), operationOptions{commandFlags: commandFlags{keytab: "synthetic", passwordPrompt: mode != "not-opted-in"}, report: report},
				func(context.Context, operationOptions) (*adSession, error) {
					sources++
					report.Line("FAIL", "Injected", "source failed")
					return nil, sourceErr
				},
				func(context.Context, operationOptions) (*adSession, error) {
					passwords++
					return &adSession{}, nil
				})
			wantSources := 0
			if mode == "inside-source" {
				wantSources = 1
				if !errors.Is(err, sourceErr) {
					t.Errorf("independent source cause lost: %v", err)
				}
			}
			if sources != wantSources || passwords != 0 || !errors.Is(err, writeErr) || !errors.Is(err, client.ErrOutputFailed) {
				t.Fatalf("output failure allowed credential work/fallback: sources=%d passwords=%d err=%v", sources, passwords, err)
			}
			if strings.Count(err.Error(), writeErr.Error()) != 1 {
				t.Fatalf("repeated credential output cause: %v", err)
			}
		})
	}
}

func TestPrincipalOutputFailureStopsFallback(t *testing.T) {
	writeErr := errors.New("required principal output failed")
	report := newTestReport(credentialStageWriter{failAt: "Injected", err: writeErr}, true)
	report.Line("FAIL", "Injected", "failed")
	outputErr := client.CheckOutput(nil, report, false)
	attempts := 0
	_, err := selectADSession(t.Context(), []string{"one@CORP.EXAMPLE", "two@CORP.EXAMPLE"},
		func(context.Context, string) (*adSession, error) {
			attempts++
			return nil, outputErr
		})
	if attempts != 1 || !errors.Is(err, writeErr) || !errors.Is(err, client.ErrOutputFailed) {
		t.Fatalf("output failure retried a principal: attempts=%d err=%v", attempts, err)
	}
}

func TestADAttemptOutputFailureBeforeCredentialAcquisition(t *testing.T) {
	for _, step := range []string{"AD identity attempt", "AD client configuration"} {
		t.Run(step, func(t *testing.T) {
			t.Setenv("KRB5_CONFIG", filepath.Join(t.TempDir(), "absent-config"))
			writeErr := errors.New("required AD setup output failed")
			report := newTestReport(credentialStageWriter{failAt: step, err: writeErr}, true)
			o := operationOptions{commandFlags: commandFlags{domain: "corp.example", realm: "CORP.EXAMPLE", dnsProbeZone: "example.com"}, report: report}
			settings, err := adOptionsForCredentials(o, kerberos.Options{
				Source: kerberos.SourceCCache,
				CCache: filepath.Join(t.TempDir(), "absent-cache"), Principal: "alice@CORP.EXAMPLE", Realm: o.realm,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			session, err := openADAttempt(ctx, o, settings)
			if session != nil {
				if closeErr := session.Close(); closeErr != nil {
					t.Error(closeErr)
				}
				t.Fatal("returned an owned session after required output failure")
			}
			if !errors.Is(err, writeErr) || !errors.Is(err, client.ErrOutputFailed) || errors.Is(err, errADCredentialsUnavailable) {
				t.Fatalf("credential acquisition ran after failed setup output: %v", err)
			}
			if strings.Count(err.Error(), writeErr.Error()) != 1 {
				t.Fatalf("repeated setup/cleanup output cause: %v", err)
			}
		})
	}
}

type shortPasswordTerminal struct {
	*fakePasswordTerminal
	writes, failAt int
}

func TestFailedADAttemptPreservesCleanupAndOutputCauses(t *testing.T) {
	for _, owned := range []bool{false, true} {
		t.Run(map[bool]string{false: "no-client", true: "owned-client"}[owned], func(t *testing.T) {
			primary := errors.New("attempt failure")
			closeErr := errors.New("attempt owner close failure")
			writeErr := errors.New("attempt cleanup report failure")
			var session adSession
			session.report = newTestReport(credentialStageWriter{
				failAt: "Failed AD attempt cleanup", err: writeErr,
			}, true)
			if owned {
				// Only ownership presence is inspected for this non-DNS failure.
				session.client = new(adclient.Client)
			}
			releases, closes := 0, 0
			session.releaseLease = func() { releases++ }
			session.closeOwner = func(ctx context.Context) error {
				if ctx.Err() != nil {
					t.Error("attempt cleanup inherited cancellation")
				}
				closes++
				return closeErr
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			err := session.closeFailedAttempt(ctx, primary)
			causes := []error{primary}
			wantCloses := 0
			if owned {
				causes = append(causes, closeErr, errADCleanup, writeErr, client.ErrOutputFailed)
				wantCloses = 1
			}
			for _, cause := range causes {
				if !errors.Is(err, cause) {
					t.Errorf("lost %v in %v", cause, err)
				}
			}
			if releases != wantCloses || closes != wantCloses {
				t.Fatalf("release=%d close=%d, want %d", releases, closes, wantCloses)
			}
		})
	}
}

func (f *shortPasswordTerminal) Write(p []byte) (int, error) {
	f.writes++
	if f.writes == f.failAt {
		return len(p) - 1, nil
	}
	return f.fakePasswordTerminal.Write(p)
}

func TestPasswordPromptShortWritesStopAndClearSecrets(t *testing.T) {
	for _, step := range []struct {
		name string
		nth  int
	}{{"notice", 1}, {"password-prompt", 2}} {
		t.Run(step.name, func(t *testing.T) {
			secret := []byte("synthetic-secret")
			terminal := &shortPasswordTerminal{fakePasswordTerminal: &fakePasswordTerminal{
				input: strings.NewReader(""), password: secret,
			}, failAt: step.nth}
			_, password, err := adcli.PromptPasswordCredentials(t.Context(), adcli.PasswordPromptConfig{
				Realm:                 "CORP.EXAMPLE",
				Principal:             "alice@CORP.EXAMPLE",
				SuppressPersistNotice: true,
				Notice:                passwordPromptNotice,
				OpenTerminal:          func() (prompt.Terminal, error) { return terminal, nil },
			})
			if !errors.Is(err, io.ErrShortWrite) || password != nil {
				t.Fatalf("short prompt write ignored: err=%v password-returned=%t", err, password != nil)
			}
			if terminal.passwordReads != 0 || terminal.writes != step.nth || terminal.principalReads != 0 {
				t.Fatalf("continued input/output after short write: %+v", terminal)
			}
		})
	}
}

func TestCredentialWarningDirectShortWrite(t *testing.T) {
	terminal := &shortPasswordTerminal{fakePasswordTerminal: &fakePasswordTerminal{}, failAt: 1}
	err := reportCredentialFailures(operationOptions{}, &adSession{failures: []error{errors.New("skipped"), errors.New("next")}}, terminal)
	if !errors.Is(err, io.ErrShortWrite) || terminal.writes != 1 {
		t.Fatalf("required skipped-identity output was lost/retried: err=%v writes=%d", err, terminal.writes)
	}
}
