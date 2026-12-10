package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/ztmail/internal/mail"
)

const passwordPromptNotice = "No usable existing credentials. Signing in with a password."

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
	req, err := deps.passwordPromptRequest(o)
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
	principal, password, promptErr := readPasswordCredentials(ctx, terminal, req, o.report)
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

func (deps commandDependencies) passwordPromptRequest(o operationOptions) (prompt.PasswordRequest, error) {
	req := prompt.PasswordRequest{
		Domain:                o.domain,
		Realm:                 o.realm,
		SuppressPersistNotice: true,
		Notice:                passwordPromptNotice,
		OnPasswordPrompt:      o.report.MarkPasswordPrompted,
	}
	if o.principal != "" {
		expected, err := promptPrincipal(o.principal, o.realm)
		if err != nil {
			return prompt.PasswordRequest{}, err
		}
		req.ExpectedPrincipal = expected
		return req, nil
	}
	userDone := o.report.Measure("Local user lookup")
	current, err := deps.currentUser()
	userDone()
	if err != nil {
		return prompt.PasswordRequest{}, fmt.Errorf("cannot guess the current user principal; specify --principal: %w", err)
	}
	req.DefaultUsername = localUsername(current.Username)
	if _, err := promptPrincipal(req.DefaultUsername, o.realm); err != nil {
		return prompt.PasswordRequest{}, err
	}
	return req, nil
}

func localUsername(username string) string {
	if separator := strings.LastIndexAny(username, `\/`); separator >= 0 {
		username = username[separator+1:]
	}
	username, _, _ = strings.Cut(username, "@")
	return username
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

func readPasswordCredentials(
	ctx context.Context,
	terminal prompt.Terminal,
	req prompt.PasswordRequest,
	report *testReport,
) (string, []byte, error) {
	done := report.Measure("Credential prompt")
	defer done()
	if err := ctx.Err(); err != nil {
		return "", nil, err //nolint:wrapcheck // Preserve the prompt cancellation cause without starting terminal output.
	}
	if err := mail.CheckOutput(nil, report, false); err != nil {
		return "", nil, err //nolint:wrapcheck // Preserve required-output classification before reading credentials.
	}
	principal, password, err := prompt.PasswordWithTerminal(ctx, terminal, req)
	err = errors.Join(err, ctx.Err())
	if err != nil {
		clear(password)
		return "", nil, fmt.Errorf("read password: %w", err)
	}
	return principal, password, nil
}
