package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/user"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adcli"
	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
)

type fakePasswordTerminal struct {
	input          *strings.Reader
	output         bytes.Buffer
	password       []byte
	passwords      [][]byte
	passwordErr    error
	writeErr       error
	onPasswordRead func()
	passwordReads  int
	principalReads int
}

func (f *fakePasswordTerminal) Read(p []byte) (int, error) {
	f.principalReads++
	return f.input.Read(p)
}

func (f *fakePasswordTerminal) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return f.output.Write(p)
}

func (f *fakePasswordTerminal) ReadPassword(_ context.Context) ([]byte, error) {
	idx := f.passwordReads
	f.passwordReads++
	if f.onPasswordRead != nil {
		f.onPasswordRead()
	}
	if len(f.passwords) > 0 {
		if idx < len(f.passwords) {
			return f.passwords[idx], f.passwordErr
		}
		return nil, f.passwordErr
	}
	return f.password, f.passwordErr
}
func (f *fakePasswordTerminal) Close() error { return nil }

func TestPasswordPromptPrincipalSelection(t *testing.T) {
	for _, tt := range []struct {
		name, input, defaultUser, expected, want string
		passwords                                [][]byte
	}{
		{"accept-default", "", "alice", "", "alice@EXAMPLE.COM", [][]byte{[]byte("synthetic-secret")}},
		{"replacement", "bob@example.com\n", "alice", "", "bob@EXAMPLE.COM", [][]byte{nil, []byte("synthetic-secret")}},
		{"unqualified-replacement", "bob\n", "alice", "", "bob@EXAMPLE.COM", [][]byte{nil, []byte("synthetic-secret")}},
		{"explicit-pinned", "", "", "explicit@EXAMPLE.COM", "explicit@EXAMPLE.COM", [][]byte{[]byte("synthetic-secret")}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			terminal := &fakePasswordTerminal{input: strings.NewReader(tt.input), passwords: tt.passwords}
			principal, password, err := adcli.PromptPasswordCredentials(context.Background(), adcli.PasswordPromptConfig{
				Realm:                 "EXAMPLE.COM",
				Principal:             tt.expected,
				SuppressPersistNotice: true,
				Notice:                passwordPromptNotice,
				OpenTerminal:          func() (prompt.Terminal, error) { return terminal, nil },
				CurrentUser:           func() (*user.User, error) { return &user.User{Username: tt.defaultUser}, nil },
			})
			defer clear(password)
			if err != nil || principal != tt.want || string(password) != "synthetic-secret" {
				t.Fatalf("principal=%q err=%v", principal, err)
			}
			if strings.Contains(terminal.output.String(), "synthetic-secret") {
				t.Fatal("password was printed")
			}
			if !strings.Contains(terminal.output.String(), passwordPromptNotice) ||
				strings.Contains(terminal.output.String(), "Kerberos ticket") {
				t.Fatalf("unexpected prompt wording: %s", &terminal.output)
			}
			if tt.expected != "" && terminal.principalReads != 0 {
				t.Fatal("explicit principal must not allow interactive replacement")
			}
		})
	}
}

func TestPasswordPromptErrors(t *testing.T) {
	for _, tt := range []struct {
		name, line string
		passwords  [][]byte
		expected   string
		err        error
	}{
		{"principal-eof", "", [][]byte{nil}, "", nil},
		{"wrong-realm", "bob@OTHER.COM\n", [][]byte{nil, []byte("synthetic")}, "", nil},
		{"invalid-principal", "bad user\n", [][]byte{nil, []byte("synthetic")}, "", nil},
		{"password-empty", "", [][]byte{nil}, "alice@EXAMPLE.COM", nil},
		{"password-eof", "", [][]byte{[]byte("partial-secret")}, "alice@EXAMPLE.COM", io.EOF},
	} {
		t.Run(tt.name, func(t *testing.T) {
			terminal := &fakePasswordTerminal{input: strings.NewReader(tt.line), passwords: tt.passwords, passwordErr: tt.err}
			_, password, err := adcli.PromptPasswordCredentials(context.Background(), adcli.PasswordPromptConfig{
				Realm:                 "EXAMPLE.COM",
				Principal:             tt.expected,
				SuppressPersistNotice: true,
				Notice:                passwordPromptNotice,
				OpenTerminal:          func() (prompt.Terminal, error) { return terminal, nil },
				CurrentUser:           func() (*user.User, error) { return &user.User{Username: "alice"}, nil },
			})
			if err == nil || password != nil {
				t.Fatal("invalid prompt input accepted")
			}
			if strings.Contains(err.Error(), "partial-secret") {
				t.Fatal("password leaked into error")
			}
			for _, secret := range terminal.passwords {
				if bytes.Contains(secret, []byte("partial-secret")) {
					t.Fatal("partial password was not cleared on read failure")
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	terminal := &fakePasswordTerminal{input: strings.NewReader("\n"), password: []byte("synthetic")}
	if _, _, err := adcli.PromptPasswordCredentials(ctx, adcli.PasswordPromptConfig{
		Realm:                 "EXAMPLE.COM",
		SuppressPersistNotice: true,
		Notice:                passwordPromptNotice,
		OpenTerminal:          func() (prompt.Terminal, error) { return terminal, nil },
		CurrentUser:           func() (*user.User, error) { return &user.User{Username: "alice"}, nil },
	}); !errors.Is(err, context.Canceled) ||
		terminal.principalReads != 0 || terminal.passwordReads != 0 {
		t.Fatal("canceled context performed prompt work")
	}
}

func TestPasswordPromptExecutionRuntimeReporting(t *testing.T) {
	for _, test := range []struct {
		name                      string
		passwordError, writeError error
		canceled                  bool
	}{
		{name: "success"},
		{name: "password-error", passwordError: io.EOF},
		{name: "terminal-write-error", writeError: errors.New("terminal output failed")},
		{name: "already-canceled", canceled: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			report := newTestReport(&output, false)
			terminal := &fakePasswordTerminal{
				input: strings.NewReader(""), password: []byte("synthetic-secret"),
				passwordErr: test.passwordError, writeErr: test.writeError,
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if test.canceled {
				cancel()
			}
			_, password, err := adcli.PromptPasswordCredentials(ctx, adcli.PasswordPromptConfig{
				Realm:                 "EXAMPLE.COM",
				SuppressPersistNotice: true,
				Notice:                passwordPromptNotice,
				OnPasswordPrompt:      report.MarkPasswordPrompted,
				OpenTerminal:          func() (prompt.Terminal, error) { return terminal, nil },
				CurrentUser:           func() (*user.User, error) { return &user.User{Username: "alice"}, nil },
			})
			clear(password)
			report.Finish(&err)
			if strings.Contains(output.String(), "Execution runtime") != (terminal.passwordReads > 0) {
				t.Errorf("execution runtime did not reflect actual password prompting:\n%s", output.String())
			}
			if strings.Contains(output.String(), "synthetic-secret") {
				t.Fatal("password leaked into report")
			}
		})
	}
}

func TestPasswordPromptWriteAndCancellationErrors(t *testing.T) {
	writeErr := errors.New("terminal output failed")
	terminal := &fakePasswordTerminal{input: strings.NewReader("\n"), writeErr: writeErr}
	if _, _, err := adcli.PromptPasswordCredentials(context.Background(), adcli.PasswordPromptConfig{
		Realm:                 "EXAMPLE.COM",
		SuppressPersistNotice: true,
		Notice:                passwordPromptNotice,
		OpenTerminal:          func() (prompt.Terminal, error) { return terminal, nil },
		CurrentUser:           func() (*user.User, error) { return &user.User{Username: "alice"}, nil },
	}); !errors.Is(err, writeErr) {
		t.Fatalf("lost terminal output error: %v", err)
	}
	if terminal.passwordReads != 0 || terminal.principalReads != 0 {
		t.Fatal("read input after prompt write failure")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	terminal = &fakePasswordTerminal{input: strings.NewReader(""), password: []byte("synthetic"), onPasswordRead: cancel}
	_, password, err := adcli.PromptPasswordCredentials(ctx, adcli.PasswordPromptConfig{
		Realm:                 "EXAMPLE.COM",
		SuppressPersistNotice: true,
		Notice:                passwordPromptNotice,
		OpenTerminal:          func() (prompt.Terminal, error) { return terminal, nil },
		CurrentUser:           func() (*user.User, error) { return &user.User{Username: "alice"}, nil },
	})
	if !errors.Is(err, context.Canceled) || password != nil || !bytes.Equal(terminal.password, make([]byte, len(terminal.password))) {
		t.Fatal("password retained after cancellation")
	}
}

func TestCredentialFallbackIsOptIn(t *testing.T) {
	calls := 0
	o := operationOptions{commandFlags: commandFlags{auth: "auto", keytab: "keytab"}}
	_, err := chooseADCredentials(context.Background(), o, func(_ context.Context, got operationOptions) (*adSession, error) {
		calls++
		if got.auth != "auto" {
			t.Fatal("default source policy changed")
		}
		return nil, errors.New("source failed")
	}, func(context.Context, operationOptions) (*adSession, error) {
		t.Fatal("password prompt was used without opt-in")
		return nil, nil
	})
	if err == nil || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestPasswordFallbackRunsLast(t *testing.T) {
	var attempts []string
	o := operationOptions{commandFlags: commandFlags{
		auth: "auto", keytab: "keytab", pkinitCert: "user.pem", pkinitKey: "user.key",
		ccache: "cache", principal: "alice@EXAMPLE.COM", passwordPrompt: true,
	}}
	sourceFailure := errors.New("source rejected")
	selected := &adSession{}
	session, err := chooseADCredentials(context.Background(), o, func(_ context.Context, attempt operationOptions) (*adSession, error) {
		attempts = append(attempts, attempt.auth)
		if attempt.principal != o.principal {
			t.Fatal("explicit principal constraint lost")
		}
		if attempt.auth == "keytab" && (attempt.ccache != "" || attempt.pkinitCert != "") {
			t.Fatal("cache or pkinit leaked into keytab attempt")
		}
		if attempt.auth == "pkinit" && (attempt.keytab != "" || attempt.ccache != "") {
			t.Fatal("keytab or cache leaked into pkinit attempt")
		}
		if attempt.auth == "ccache" && (attempt.keytab != "" || attempt.pkinitCert != "") {
			t.Fatal("keytab or pkinit leaked into cache attempt")
		}
		return nil, sourceFailure
	}, func(_ context.Context, got operationOptions) (*adSession, error) {
		attempts = append(attempts, "password")
		if got.principal != o.principal {
			t.Fatal("password fallback lost explicit principal")
		}
		return selected, nil
	})
	want := []string{"keytab", "pkinit", "ccache"}
	if runtime.GOOS == "windows" {
		want = append(want, "sspi")
	}
	want = append(want, "password")
	if err != nil || session != selected || !reflect.DeepEqual(attempts, want) || len(session.failures) != len(want)-1 {
		t.Fatalf("attempts=%v failures=%v err=%v", attempts, session.failures, err)
	}
}

func TestEarlierCredentialSuccessSkipsPassword(t *testing.T) {
	selected := &adSession{}
	session, err := chooseADCredentials(context.Background(), operationOptions{commandFlags: commandFlags{auth: "auto", passwordPrompt: true}},
		func(context.Context, operationOptions) (*adSession, error) { return selected, nil },
		func(context.Context, operationOptions) (*adSession, error) {
			t.Fatal("unnecessary password prompt")
			return nil, nil
		})
	if err != nil || session != selected {
		t.Fatalf("session=%v err=%v", session, err)
	}
}

func TestFatalCredentialFailureStopsPasswordFallback(t *testing.T) {
	for _, failure := range []error{context.Canceled, kerberos.ErrClosed, kerberos.ErrCapacity, errADCleanup} {
		_, err := chooseADCredentials(context.Background(), operationOptions{commandFlags: commandFlags{auth: "auto", passwordPrompt: true}},
			func(context.Context, operationOptions) (*adSession, error) { return nil, failure },
			func(context.Context, operationOptions) (*adSession, error) {
				t.Fatal("prompt after fatal error")
				return nil, nil
			})
		if !errors.Is(err, failure) {
			t.Fatalf("lost error: %v", err)
		}
	}
}

func TestCredentialStageTimeoutCanFallBack(t *testing.T) {
	prompted := false
	selected := &adSession{}
	session, err := chooseADCredentials(context.Background(), operationOptions{commandFlags: commandFlags{auth: "auto", passwordPrompt: true}},
		func(context.Context, operationOptions) (*adSession, error) { return nil, context.DeadlineExceeded },
		func(context.Context, operationOptions) (*adSession, error) { prompted = true; return selected, nil })
	if err != nil || session != selected || !prompted {
		t.Fatalf("stage timeout prevented fallback: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err = chooseADCredentials(ctx, operationOptions{commandFlags: commandFlags{auth: "auto", passwordPrompt: true}},
		func(context.Context, operationOptions) (*adSession, error) { cancel(); return nil, context.Canceled },
		func(context.Context, operationOptions) (*adSession, error) {
			t.Fatal("prompt after parent cancellation")
			return nil, nil
		})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("lost parent cancellation: %v", err)
	}
}

func TestPasswordFallbackPreservesErrors(t *testing.T) {
	sourceErr, passwordErr := errors.New("cache rejected"), errors.New("password rejected")
	_, err := chooseADCredentials(context.Background(), operationOptions{commandFlags: commandFlags{auth: "auto", passwordPrompt: true}},
		func(context.Context, operationOptions) (*adSession, error) { return nil, sourceErr },
		func(context.Context, operationOptions) (*adSession, error) { return nil, passwordErr })
	if !errors.Is(err, sourceErr) || !errors.Is(err, passwordErr) {
		t.Fatalf("lost fallback causes: %v", err)
	}
	if !errors.Is(err, errADPasswordFailure) || errors.Is(err, errADNonCredentialFailure) {
		t.Fatalf("password failure mislabeled as configuration/post-acquisition failure: %v", err)
	}
	if shouldFallbackToSendmail(context.Background(), operationOptions{}, errors.Join(errADCredentialsUnavailable, err)) {
		t.Fatal("password sign-in failure allowed native sendmail fallback")
	}
}

func TestPasswordSDKConfigurationDoesNotConsultFailedCache(t *testing.T) {
	t.Setenv("KRB5CCNAME", "KCM:unsupported")
	t.Setenv("KRB5_CONFIG", "/does-not-exist/krb5.conf")
	o := operationOptions{commandFlags: commandFlags{auth: "auto", domain: "corp.example", realm: "CORP.EXAMPLE", dnsProbeZone: "example.com"}}
	credentials := kerberos.Options{Source: kerberos.SourcePassword, Principal: "alice@CORP.EXAMPLE", Realm: o.realm, Password: "synthetic"}
	settings, err := adOptionsForCredentials(o, credentials)
	if err != nil {
		t.Fatal(err)
	}
	client, err := adclient.NewAD(settings)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := client.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
