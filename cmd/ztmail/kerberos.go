package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/adcli"
	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ztmail/client"
)

type adSession struct {
	client          *adclient.Client
	lease           *kerberos.Lease
	identity        kerberos.Identity
	mail            string
	hostWithoutMail bool
	failures        []error
	report          *testReport
	releaseLease    func()
	closeOwner      func(context.Context) error
}

const (
	credentialSourceAuto   = "auto"
	credentialSourceKeytab = string(kerberos.SourceKeytab)
	credentialSourceCCache = string(kerberos.SourceCCache)
	credentialSourceSSPI   = string(kerberos.SourceSSPI)
	credentialSourcePKINIT = string(kerberos.SourcePKINIT)
	adCleanupTimeout       = 5 * time.Second
)

var (
	errADCleanup                = errors.New("AD credential cleanup failed")
	errADCredentialsUnavailable = errors.New("AD credential acquisition unavailable")
	errADNonCredentialFailure   = errors.New("AD configuration or post-acquisition failure")
	errADPasswordFailure        = errors.New("password sign-in failed")
)

func summarizeADFailure(o operationOptions, err error) error {
	if o.verbose || errors.Is(err, errADCleanup) || errors.Is(err, context.Canceled) ||
		errors.Is(err, client.ErrOutputFailed) || errors.Is(err, client.ErrAcceptedOutput) {
		return err
	}
	return adcli.SummarizeDNSFailure(err, o.domain, o.realm) //nolint:wrapcheck // Preserve adcli.DNSFailureSummary and original error identity.
}

func credentialConfig(o operationOptions) adcli.CredentialConfig {
	return adcli.CredentialConfig{
		Source:        o.auth,
		Keytab:        o.keytab,
		CCache:        o.ccache,
		PKINITCert:    o.pkinitCert,
		PKINITKey:     o.pkinitKey,
		PKINITCA:      o.pkinitCA,
		Principal:     o.principal,
		Realm:         o.realm,
		AllowFallback: o.passwordPrompt,
	}
}

func adOptions(o operationOptions) (adclient.ADOptions, error) {
	credentials, err := credentialConfig(o).Build()
	if err != nil {
		return adclient.ADOptions{}, err //nolint:wrapcheck // Preserve adcli credential-resolution error identity and diagnostics.
	}
	return adOptionsForCredentials(o, credentials)
}

func adOptionsForCredentials(o operationOptions, credentials kerberos.Options) (adclient.ADOptions, error) {
	cfg := adcli.ClientConfig{
		Domain:       o.domain,
		DNSServers:   o.dnsServers,
		DNSProbeZone: o.dnsProbeZone,
		LDAPCA:       o.ldapCA,
		Logger:       o.logger,
	}
	if o.report != nil {
		cfg.DNSDiagnostic = o.report.DNSDiagnostic
		cfg.DNSSummary = o.report.DNSSummary
		cfg.Hooks = observe.Hooks{
			Observe:  o.report.Operation,
			Exchange: o.report.Exchange,
			Logger:   o.logger,
		}
		if o.debug {
			cfg.Inventory = o.report.Inventory
			cfg.Hooks.Trace = o.report.Trace
		}
	}
	settings, err := cfg.Build(credentials)
	if err != nil {
		return adclient.ADOptions{}, err //nolint:wrapcheck // Preserve adcli bootstrap, trust, and AD options diagnostics.
	}
	protection, err := resolveZTLDAPProtection(o.ldapProtection, o.ldapCA)
	if err != nil {
		return adclient.ADOptions{}, err
	}
	settings.Protection = protection
	if protection == "gss_seal" {
		settings.Trust = nil
	}
	return settings, nil
}

func resolveZTLDAPProtection(rawProtection, rawCA string) (string, error) {
	caFile := strings.TrimSpace(rawCA)
	protection := strings.ToLower(strings.TrimSpace(rawProtection))
	if protection == "" {
		if caFile != "" {
			return "tls", nil
		}
		return "gss_seal", nil
	}
	switch protection {
	case "gss_seal":
		if caFile != "" {
			return "", errors.New("--ldap-ca cannot be combined with --ldap-protection=gss_seal (use --ldap-protection=tls)")
		}
		return "gss_seal", nil
	case "tls":
		return "tls", nil
	default:
		return "", fmt.Errorf("unsupported --ldap-protection %q (expected gss_seal or tls)", rawProtection)
	}
}

func (deps commandDependencies) openAD(ctx context.Context, o operationOptions) (*adSession, error) {
	session, err := chooseADCredentials(
		ctx,
		o,
		func(ctx context.Context, attempt operationOptions) (*adSession, error) {
			if !o.passwordPrompt {
				return deps.openADSource(ctx, attempt)
			}
			ctx, cancel := context.WithTimeout(ctx, o.timeout)
			defer cancel()
			return deps.openADSource(ctx, attempt)
		},
		deps.openADPassword,
	)
	return session, summarizeADFailure(o, err)
}

func chooseADCredentials(ctx context.Context, o operationOptions, trySource func(context.Context, operationOptions) (*adSession, error),
	tryPassword func(context.Context, operationOptions) (*adSession, error),
) (*adSession, error) {
	if err := client.CheckOutput(nil, o.report, false); err != nil {
		return nil, err //nolint:wrapcheck // Preserve required-output classification so credential fallback stops before prompting.
	}
	if !o.passwordPrompt {
		return trySource(ctx, o)
	}
	issuesStart := o.report.IssueCheckpoint()
	attempts := credentialConfig(o).FallbackAttempts()
	var failures []error
	for _, cfg := range attempts {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(append(failures, err)...)
		}
		attempt := o
		attempt.auth, attempt.keytab, attempt.ccache = cfg.Source, cfg.Keytab, cfg.CCache
		attempt.pkinitCert, attempt.pkinitKey, attempt.pkinitCA = cfg.PKINITCert, cfg.PKINITKey, cfg.PKINITCA
		session, err := trySource(ctx, attempt)
		if err == nil {
			session.failures = append(failures, session.failures...)
			return session, nil
		}
		err = client.JoinOutput(err, nil, o.report, false)
		failures = append(failures, fmt.Errorf("%s: %w", cfg.Source, err))
		if stopCredentialFallback(ctx, err) {
			return nil, errors.Join(failures...)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(append(failures, err)...)
	}
	issuesEnd := o.report.IssueCheckpoint()
	session, err := tryPassword(ctx, o)
	if err != nil {
		return nil, errors.Join(append(failures, fmt.Errorf("%w: %w", errADPasswordFailure, err))...)
	}
	o.report.RecoverIssues(issuesStart, issuesEnd)
	session.failures = append(failures, session.failures...)
	return session, nil
}

func reportCredentialFailures(o operationOptions, session *adSession, log io.Writer) error {
	log = client.TrackOutput(log)
	if err := client.CheckOutput(log, o.report, false); err != nil {
		return err //nolint:wrapcheck // Preserve the required-output cause before reporting any skipped credentials.
	}
	if o.passwordPrompt && session.identity.Source == kerberos.SourcePassword && !o.verbose {
		return nil
	}
	for _, failure := range session.failures {
		if o.report != nil {
			o.report.Line("WARN", "Skipped credential identity", failure.Error())
		} else {
			if _, writeErr := fmt.Fprintf(log, "Warning: skipped unusable AD identity: %v\n", failure); writeErr != nil {
				return fmt.Errorf("report skipped credential identity: %w", client.CheckOutput(log, o.report, false))
			}
		}
		if err := client.CheckOutput(log, o.report, false); err != nil {
			return fmt.Errorf("report skipped credential identity: %w", err)
		}
	}
	return nil
}

func stopCredentialFallback(ctx context.Context, err error) bool {
	return adcli.IsFatalFallbackError(ctx, err) ||
		errors.Is(err, errADCleanup) ||
		errors.Is(err, client.ErrOutputFailed) ||
		errors.Is(err, client.ErrAcceptedOutput)
}

func (deps commandDependencies) openADSource(ctx context.Context, o operationOptions) (*adSession, error) {
	configDone := o.report.Measure("AD source configuration")
	settings, err := adOptions(o)
	configDone()
	o.report.Step(
		"AD source configuration",
		err,
		fmt.Sprintf("source=%q principal=%q", settings.Credentials.Source, settings.Credentials.Principal),
	)
	err = client.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errADNonCredentialFailure, err)
	}
	candidates := []string{settings.Credentials.Principal}
	if settings.Credentials.Source == kerberos.SourceKeytab && settings.Credentials.Principal == "" {
		inspectDone := o.report.Measure("Keytab inspection")
		principals, entryCount, inspectErr := keytab.InspectAccountPrincipals(settings.Credentials.Keytab, o.realm)
		inspectDone()
		o.report.Step("Keytab inspection", inspectErr, fmt.Sprintf("%d entries, candidates=%q", entryCount, principals))
		inspectErr = client.JoinOutput(inspectErr, nil, o.report, false)
		if inspectErr != nil {
			return nil, fmt.Errorf("%w: %w", errADCredentialsUnavailable, inspectErr)
		}
		candidates = principals
	}
	return selectADSession(ctx, candidates, func(ctx context.Context, principal string) (*adSession, error) {
		attempt := settings
		attempt.Credentials.Principal = principal
		return deps.attemptAD(ctx, o, attempt)
	})
}

func selectADSession(
	ctx context.Context,
	candidates []string,
	try func(context.Context, string) (*adSession, error),
) (*adSession, error) {
	var failures []error
	for _, principal := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(append(failures, err)...)
		}
		session, err := try(ctx, principal)
		if err == nil {
			session.failures = failures
			return session, nil
		}
		failures = append(failures, fmt.Errorf("principal %q: %w", principal, err))
		if stopCredentialFallback(ctx, err) {
			break
		}
	}
	return nil, errors.Join(
		append([]error{errors.New("no usable AD credential identity; all principal attempts failed")}, failures...)...)
}

func openADAttempt(ctx context.Context, o operationOptions, settings adclient.ADOptions) (_ *adSession, err error) {
	o.report.Line(
		"INFO",
		"AD identity attempt",
		fmt.Sprintf("source=%q principal=%q realm=%q (empty principal means auto-selection)",
			settings.Credentials.Source, settings.Credentials.Principal, settings.Credentials.Realm),
	)
	if outputErr := client.CheckOutput(nil, o.report, false); outputErr != nil {
		return nil, outputErr //nolint:wrapcheck // Preserve required-output classification before acquiring credentials.
	}
	setupDone := o.report.Measure("AD client setup")
	adClient, err := adclient.NewAD(settings)
	setupDone()
	session := new(adSession)
	session.client = adClient
	session.report = o.report

	if adClient != nil {
		session.closeOwner = adClient.Close
	}
	defer func() {
		if err != nil {
			err = session.closeFailedAttempt(ctx, err)
		}
	}()
	o.report.Step("AD client configuration", err, "SDK DNS, KDC discovery, and protected LDAP configured")
	err = client.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errADNonCredentialFailure, err)
	}
	session.lease, err = adClient.Credentials().Acquire(ctx)
	if session.lease != nil {
		session.releaseLease = session.lease.Release
	}
	o.report.Step("Acquire credential lease", err, "credentials acquired")
	err = client.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return nil, fmt.Errorf("acquire AD credentials: %w: %w", errADCredentialsUnavailable, err)
	}
	session.identity, err = session.lease.Identity()
	o.report.Value("User", session.identity.Principal)
	reportCredentialSource(o.report, session.identity.Source, settings.Credentials)
	o.report.Step("Credential identity", err, fmt.Sprintf("principal=%q realm=%q krb/gssapi source=%q",
		session.identity.Principal, session.identity.Realm, session.identity.Source))
	err = client.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return nil, fmt.Errorf("credential identity: %w: %w", errADNonCredentialFailure, err)
	}
	if !o.setDefaultFromAD {
		_, err = session.lease.ServiceTicket(ctx, o.spn)
		o.report.Step("SMTP service ticket", err, fmt.Sprintf("SPN=%q", o.spn))
		err = client.JoinOutput(err, nil, o.report, false)
		if err != nil {
			return nil, fmt.Errorf("get SMTP service ticket: %w: %w", errADNonCredentialFailure, err)
		}
	}
	if err = session.lookupCanonicalMail(ctx, o); err != nil {
		return nil, err
	}
	if outputErr := client.CheckOutput(nil, o.report, false); outputErr != nil {
		return nil, outputErr //nolint:wrapcheck // Preserve required-output classification after mailbox discovery.
	}
	return session, nil
}

func (s *adSession) lookupCanonicalMail(ctx context.Context, o operationOptions) error {
	if o.from != "" && !o.needOwnMail {
		o.report.Line("SKIP", "Canonical AD mail lookup",
			"configured sender override; LDAP lookup is not required by this authentication path")
		return nil
	}
	candidates := o.ldapRaceCandidates
	if o.noLDAPRace {
		candidates = 0
	}
	mailbox, err := s.client.LookupCanonicalMailbox(ctx, s.identity.Principal, s.identity.Realm, candidates)
	return s.recordCanonicalMail(o, mailbox, err)
}

func (s *adSession) recordCanonicalMail(o operationOptions, mailbox directory.CanonicalMailbox, err error) error {
	s.mail, s.hostWithoutMail = mailbox.Address, mailbox.IsComputer
	if err == nil && s.hostWithoutMail {
		o.report.Line(
			"WARN",
			"Canonical AD mail lookup",
			"host directory account has no canonical mailbox; authenticated host credentials retained",
		)
	} else {
		o.report.Step("Canonical AD mail lookup", err,
			fmt.Sprintf("principal=%q mail=%q", s.identity.Principal, s.mail))
	}
	err = client.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return fmt.Errorf(
			"canonical AD mail for %s (a sender override does not supply an authenticated own-recipient address): %w: %w",
			s.identity.Principal,
			errADNonCredentialFailure,
			err,
		)
	}
	return nil
}

func reportCredentialSource(report *testReport, source kerberos.Source, credentials kerberos.Options) {
	report.Value("Cred source", string(source))
	report.Value("Cred source path", credentials.SourcePath(source))
}

func (s *adSession) Close() error {
	done := s.report.Measure("AD credential cleanup")
	defer done()
	if s.releaseLease != nil {
		s.releaseLease()
	}
	if s.closeOwner == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), adCleanupTimeout)
	defer cancel()
	return s.closeOwner(ctx)
}

func (s *adSession) diagnoseDNS(ctx context.Context, lookupErr error) {
	if s.report == nil {
		return
	}
	if err := s.client.DiagnoseDNS(ctx, lookupErr); err != nil {
		s.report.Step("DNS failure diagnostics", err, "")
	}
}

func (s *adSession) closeFailedAttempt(ctx context.Context, err error) error {
	err = client.JoinOutput(err, nil, s.report, false)
	if s.client != nil {
		if !errors.Is(err, client.ErrOutputFailed) {
			s.diagnoseDNS(ctx, err)
		}
		closeErr := s.Close()
		s.report.Step("Failed AD attempt cleanup", closeErr, "credential owner closed")
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("%w: %w", errADCleanup, closeErr))
		}
	}
	return client.JoinOutput(err, nil, s.report, false) //nolint:wrapcheck // JoinOutput already preserves causes and output classification.
}
