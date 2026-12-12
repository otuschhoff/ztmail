package main

import (
	"context"

	"github.com/otuschhoff/adbind/ad/adcli"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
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
	hooks := observe.Hooks{Logger: o.logger}
	var onPasswordPrompt func()
	if o.report != nil {
		hooks.Observe = o.report.Operation
		onPasswordPrompt = o.report.MarkPasswordPrompted
	}
	principal, password, err := adcli.PromptPasswordCredentials(ctx, adcli.PasswordPromptConfig{
		Domain:                o.domain,
		Realm:                 o.realm,
		Principal:             o.principal,
		Notice:                passwordPromptNotice,
		SuppressPersistNotice: true,
		OnPasswordPrompt:      onPasswordPrompt,
		Hooks:                 hooks,
		OpenTerminal:          deps.openTerminal,
		CurrentUser:           deps.currentUser,
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve adcli prompt/terminal/cancellation diagnostics.
	}
	defer clear(password)
	credentials.Principal, credentials.Password = principal, string(password)
	credentials.Hooks = settings.Credentials.Hooks
	settings.Credentials = credentials
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	return deps.attemptAD(ctx, o, settings)
}
