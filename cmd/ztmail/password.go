package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/ztmail/internal/mail"
)

type passwordTerminal interface {
	io.Reader
	io.Writer
	ReadPassword() ([]byte, error)
	Close() error
}

type consoleTerminal struct {
	input, output *os.File
}

func (t *consoleTerminal) Read(p []byte) (int, error) {
	return t.input.Read(p) //nolint:wrapcheck // io.Reader adapter must preserve EOF identity and the underlying read error.
}

func (t *consoleTerminal) Write(p []byte) (int, error) {
	return t.output.Write(p) //nolint:wrapcheck // io.Writer adapter preserves the terminal error for prompt output classification.
}

func (t *consoleTerminal) ReadPassword() ([]byte, error) {
	return term.ReadPassword(int(t.input.Fd())) //nolint:wrapcheck // readPasswordCredentials supplies the read-password context and clears secrets on error.
}

func (t *consoleTerminal) Close() error {
	err := t.input.Close()
	if t.input != t.output {
		err = errors.Join(err, t.output.Close())
	}
	return err
}

func (deps commandDependencies) openADPassword(ctx context.Context, o operationOptions) (*adSession, error) {
	if err := mail.CheckOutput(nil, o.report, false); err != nil {
		return nil, err //nolint:wrapcheck // Preserve required-output classification before configuring or requesting secrets.
	}
	// Build the common AD configuration before asking for a secret.
	configDone := o.report.Measure("AD source configuration")
	var credentials kerberos.Options
	credentials.Source, credentials.Realm = kerberos.SourcePassword, o.realm
	settings, err := adOptionsForCredentials(o, credentials)
	configDone()
	if err != nil {
		return nil, err
	}
	explicit := o.principal
	guess := explicit
	if guess == "" {
		userDone := o.report.Measure("Local user lookup")
		current, userErr := deps.currentUser()
		userDone()
		if userErr != nil {
			return nil, fmt.Errorf("cannot guess the current user principal; specify --principal: %w", userErr)
		}
		guess = guessedPrincipal(current.Username, o.realm)
	}
	guess, err = promptPrincipal(guess, o.realm)
	if err != nil {
		return nil, err
	}
	terminal, err := deps.openTerminal()
	if err != nil {
		return nil, fmt.Errorf(
			"password fallback requires a controlling terminal; message stdin is never used for credentials: %w",
			err,
		)
	}
	principal, password, promptErr := readPasswordCredentials(ctx, terminal, guess, explicit != "", o.realm, o.report)
	closeErr := terminal.Close()
	if promptErr != nil || closeErr != nil {
		clear(password)
		return nil, errors.Join(promptErr, closeErr)
	}
	defer clear(password)
	credentials.Principal, credentials.Password = principal, string(password)
	credentials.Hooks = settings.Credentials.Hooks
	settings.Credentials = credentials
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	return deps.attemptAD(ctx, o, settings)
}

func guessedPrincipal(username, realm string) string {
	if separator := strings.LastIndexAny(username, `\/`); separator >= 0 {
		username = username[separator+1:]
	}
	username, _, _ = strings.Cut(username, "@")
	return username + "@" + strings.ToUpper(realm)
}

func promptPrincipal(principal, realm string) (string, error) {
	if !strings.Contains(principal, "@") {
		principal += "@" + strings.ToUpper(realm)
	}
	components, err := keytab.ParsePrincipal(principal, realm)
	if err != nil {
		return "", fmt.Errorf("invalid password principal; use user@%s: %w", realm, err)
	}
	return strings.Join(components, "/") + "@" + strings.ToUpper(realm), nil
}

func readPasswordCredentials(ctx context.Context, terminal passwordTerminal, guess string, pinned bool, realm string, report *testReport) (string, []byte, error) {
	done := report.Measure("Credential prompt")
	defer done()
	if err := ctx.Err(); err != nil {
		return "", nil, err //nolint:wrapcheck // Preserve the prompt cancellation cause without starting terminal output.
	}
	if err := mail.CheckOutput(nil, report, false); err != nil {
		return "", nil, err //nolint:wrapcheck // Preserve required-output classification before reading credentials.
	}
	output := mail.TrackOutput(terminal)
	if _, err := fmt.Fprintln(output, "No usable existing credentials. Signing in with a password."); err != nil {
		return "", nil, err //nolint:wrapcheck // Preserve the terminal writer failure; subsequent credential input must not run.
	}
	principal, err := readPromptPrincipal(ctx, terminal, output, guess, pinned)
	if err != nil {
		return "", nil, err
	}
	principal, err = promptPrincipal(principal, realm)
	if err != nil {
		return "", nil, err
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return "", nil, contextErr //nolint:wrapcheck // Preserve the prompt cancellation cause unchanged.
	}
	if _, writeErr := fmt.Fprintf(output, "Password for %s: ", principal); writeErr != nil {
		return "", nil, writeErr //nolint:wrapcheck // Preserve the terminal writer failure; no further secret input is allowed.
	}
	report.MarkPasswordPrompted()
	password, err := terminal.ReadPassword()
	_, newlineErr := fmt.Fprintln(output)
	err = errors.Join(err, newlineErr, ctx.Err())
	if err == nil && len(password) == 0 {
		err = errors.New("empty password is not allowed")
	}
	if err != nil {
		clear(password)
		return "", nil, fmt.Errorf("read password: %w", err)
	}
	return principal, password, nil
}

func readPromptPrincipal(ctx context.Context, terminal io.Reader, output io.Writer, guess string, pinned bool) (string, error) {
	if pinned {
		if _, err := fmt.Fprintf(output, "Kerberos principal (--principal): %s\n", guess); err != nil {
			return "", err //nolint:wrapcheck // Preserve the terminal writer failure before reading credentials.
		}
		return guess, nil
	}
	if _, err := fmt.Fprintf(output, "Kerberos principal [%s] (Enter to accept): ", guess); err != nil {
		return "", err //nolint:wrapcheck // Preserve the terminal writer failure before reading credentials.
	}
	input, err := readPrincipalLine(ctx, terminal)
	if err != nil {
		return "", fmt.Errorf("read principal: %w", err)
	}
	if input != "" {
		return input, nil
	}
	return guess, nil
}

func readPrincipalLine(ctx context.Context, input io.Reader) (string, error) {
	var line []byte
	var b [1]byte
	for len(line) <= 1024 {
		if err := ctx.Err(); err != nil {
			return "", err //nolint:wrapcheck // The principal-prompt caller owns read context; retain the cancellation cause here.
		}
		n, err := input.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				return strings.TrimSuffix(string(line), "\r"), nil
			}
			line = append(line, b[0])
		}
		if err != nil {
			return "", err //nolint:wrapcheck // Preserve EOF/read identity; the principal-prompt caller adds read context.
		}
		if n == 0 {
			return "", io.ErrNoProgress
		}
	}
	return "", errors.New("principal exceeds 1024 bytes")
}
