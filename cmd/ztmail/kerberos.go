package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/ztmail/internal/mail"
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
	windowsPlatform        = "windows"
	adCleanupTimeout       = 5 * time.Second
)

var (
	errADCleanup                = errors.New("AD credential cleanup failed")
	errADCredentialsUnavailable = errors.New("AD credential acquisition unavailable")
	errADNonCredentialFailure   = errors.New("AD configuration or post-acquisition failure")
	errADPasswordFailure        = errors.New("password sign-in failed")
)

type adDNSFailure struct {
	cause   error
	failure *dns.Failure
	domain  string
	realm   string
}

func (e *adDNSFailure) Error() string {
	return fmt.Sprintf(
		"AD DNS discovery failed for domain %q (realm %q): %s %s via %s: %v; check the DNS "+
			"server or specify --dns-server with an AD-capable DNS server IP; use --verbose for "+
			"the full credential and Kerberos errors",
		e.domain,
		e.realm,
		strings.TrimPrefix(e.failure.Kind.String(), "Type"),
		e.failure.Stage,
		e.failure.Server,
		e.failure.Cause,
	)
}

func (e *adDNSFailure) Unwrap() error { return e.cause }

func summarizeADFailure(o operationOptions, err error) error {
	if o.verbose || errors.Is(err, errADCleanup) || errors.Is(err, context.Canceled) ||
		errors.Is(err, mail.ErrOutputFailed) || errors.Is(err, mail.ErrAcceptedOutput) {
		return err
	}
	var failure *dns.Failure
	if !errors.As(err, &failure) || !failure.Server.IsValid() {
		return err
	}
	return &adDNSFailure{cause: err, failure: failure, domain: o.domain, realm: o.realm}
}

func credentialOptions(o operationOptions) (kerberos.Options, error) {
	var credentials kerberos.Options
	credentials.Realm = o.realm
	credentials.Principal = o.principal

	switch {
	case o.auth != credentialSourceAuto:
		credentials.Source = kerberos.Source(o.auth)
	case o.keytab != "":
		credentials.Source = kerberos.SourceKeytab
	case o.ccache != "":
		credentials.Source = kerberos.SourceCCache
	case runtime.GOOS == windowsPlatform:
		credentials.Source = kerberos.SourceSSPI
	default:
		credentials.Source = kerberos.SourceCCache
	}
	var err error
	if credentials.Source == kerberos.SourceKeytab {
		credentials.Keytab, err = filepath.Abs(o.keytab)
	}
	if credentials.Source == kerberos.SourceCCache {
		path := o.ccache
		if path == "" {
			path = os.Getenv("KRB5CCNAME")
		}
		if path == "" && runtime.GOOS != windowsPlatform {
			path = fmt.Sprintf("/tmp/krb5cc_%d", os.Getuid())
		}
		if path == "" {
			return credentials, errors.New("--cred-source ccache requires --ccache or KRB5CCNAME")
		}
		credentials.CCache, err = cachePath(path)
	}
	if err != nil {
		return credentials, err
	}
	if credentials.Principal != "" && !strings.Contains(credentials.Principal, "@") {
		credentials.Principal += "@" + o.realm
	}
	return credentials, nil
}

func cachePath(path string) (string, error) {
	if after, ok := strings.CutPrefix(path, "FILE:"); ok {
		path = after
	} else if i := strings.IndexByte(path, ':'); i >= 0 &&
		(i != 1 || len(path) <= 2 || (path[2] != '\\' && path[2] != '/')) {
		return "", errors.New("only read-only FILE credential caches are supported; specify --ccache or --keytab")
	}
	if path == "" {
		return "", errors.New("empty credential cache path")
	}
	return filepath.Abs(path) //nolint:wrapcheck // Preserve path-resolution diagnostics; the AD source configuration caller owns context.
}

func adOptions(o operationOptions) (adclient.ADOptions, error) {
	credentials, err := credentialOptions(o)
	if err != nil {
		return adclient.ADOptions{}, err
	}
	return adOptionsForCredentials(o, credentials)
}

func adOptionsForCredentials(o operationOptions, credentials kerberos.Options) (adclient.ADOptions, error) {
	var dns addns.Options
	dns.Domain = o.domain
	dns.RecursionProbeZone = o.dnsProbeZone
	dns.QualificationPolicy = addns.QualificationOptimistic

	if o.report != nil {
		dns.Diagnostics = addns.DiagnosticOptions{
			Enabled: true, Observe: o.report.DNSDiagnostic,
			Timeout:     0,
			MinInterval: 0,
		}
	}
	var err error
	dns.Bootstrap, err = parseDNSServers(o.dnsServers)
	if err != nil {
		return adclient.ADOptions{}, err
	}
	if len(dns.Bootstrap) != 0 {
		dns.BootstrapMethods = []addns.BootstrapMethod{addns.BootstrapExplicit}
	}
	trust, err := adclient.NewTrust(adclient.TrustPolicy{
		Protection: "tls", CAFile: o.ldapCA,
		Revocation: "",
	})
	if err != nil {
		return adclient.ADOptions{}, fmt.Errorf("LDAP TLS trust: %w", err)
	}
	var settings adclient.ADOptions
	settings.DNS = dns
	settings.Credentials = credentials
	settings.Trust = trust
	settings.Protection = "tls"
	settings.Hooks.Logger = o.logger
	settings.Credentials.Hooks.Logger = o.logger
	settings.Discovery.Hooks.Logger = o.logger

	if o.report != nil {
		settings.DNSSummary = o.report.DNSSummary
		if o.debug {
			settings.Discovery.Inventory = o.report.Inventory
			settings.Hooks.Trace = o.report.Trace
		}
		hooks := observe.Hooks{
			Observe: o.report.Operation, Exchange: o.report.Exchange,
			Logger: o.logger,
			Trace:  nil,
		}
		hooks.Trace = settings.Hooks.Trace
		settings.Hooks = hooks
		settings.Credentials.Hooks = observe.Hooks{
			Observe:  o.report.Operation,
			Logger:   o.logger,
			Exchange: nil,
			Trace:    nil,
		}
		settings.Discovery.Hooks = observe.Hooks{
			Observe:  o.report.Operation,
			Logger:   o.logger,
			Exchange: nil,
			Trace:    nil,
		}
	}
	return settings, nil
}

func openAD(ctx context.Context, o operationOptions) (*adSession, error) {
	return systemDependencies().openAD(ctx, o)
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
	if err := mail.CheckOutput(nil, o.report, false); err != nil {
		return nil, err //nolint:wrapcheck // Preserve required-output classification so credential fallback stops before prompting.
	}
	if !o.passwordPrompt {
		return trySource(ctx, o)
	}
	issuesStart := o.report.IssueCheckpoint()
	sources := credentialSources(o)
	var failures []error
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(append(failures, err)...)
		}
		attempt := credentialAttempt(o, source)
		session, err := trySource(ctx, attempt)
		if err == nil {
			session.failures = append(failures, session.failures...)
			return session, nil
		}
		err = mail.JoinOutput(err, nil, o.report, false)
		failures = append(failures, fmt.Errorf("%s: %w", source, err))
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

func credentialSources(o operationOptions) []string {
	var sources []string
	if o.keytab != "" {
		sources = append(sources, credentialSourceKeytab)
	}
	sources = append(sources, credentialSourceCCache)
	if runtime.GOOS == windowsPlatform {
		sources = append(sources, credentialSourceSSPI)
	}
	return sources
}

func credentialAttempt(o operationOptions, source string) operationOptions {
	o.auth = source
	if source != credentialSourceKeytab {
		o.keytab = ""
	}
	if source != credentialSourceCCache {
		o.ccache = ""
	}
	return o
}

func reportCredentialFailures(o operationOptions, session *adSession, log io.Writer) error {
	log = mail.TrackOutput(log)
	if err := mail.CheckOutput(log, o.report, false); err != nil {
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
				return fmt.Errorf("report skipped credential identity: %w", mail.CheckOutput(log, o.report, false))
			}
		}
		if err := mail.CheckOutput(log, o.report, false); err != nil {
			return fmt.Errorf("report skipped credential identity: %w", err)
		}
	}
	return nil
}

func stopCredentialFallback(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled) ||
		errors.Is(err, kerberos.ErrClosed) || errors.Is(err, kerberos.ErrCapacity) || errors.Is(err, errADCleanup) ||
		errors.Is(err, mail.ErrOutputFailed) || errors.Is(err, mail.ErrAcceptedOutput)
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
	err = mail.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errADNonCredentialFailure, err)
	}
	candidates := []string{settings.Credentials.Principal}
	if settings.Credentials.Source == kerberos.SourceKeytab && settings.Credentials.Principal == "" {
		inspectDone := o.report.Measure("Keytab inspection")
		entries, err := keytab.Inspect(settings.Credentials.Keytab)
		inspectDone()
		o.report.Step("Keytab inspection", err, fmt.Sprintf("%d entries", len(entries)))
		err = mail.JoinOutput(err, nil, o.report, false)
		if err != nil {
			return nil, fmt.Errorf("inspect keytab: %w: %w", errADCredentialsUnavailable, err)
		}
		principalDone := o.report.Measure("Keytab principal selection")
		candidates, err = principalCandidates(entries, o.realm)
		principalDone()
		o.report.Step("Keytab principal selection", err, fmt.Sprintf("candidates=%q", candidates))
		err = mail.JoinOutput(err, nil, o.report, false)
		if err != nil {
			return nil, fmt.Errorf("keytab principal selection: %w: %w", errADCredentialsUnavailable, err)
		}
	}
	return selectADSession(ctx, candidates, func(ctx context.Context, principal string) (*adSession, error) {
		attempt := settings
		attempt.Credentials.Principal = principal
		return deps.attemptAD(ctx, o, attempt)
	})
}

func principalCandidates(entries []keytab.EntryMetadata, realm string) ([]string, error) {
	seen := make(map[string]bool)
	var candidates []string
	for _, entry := range entries {
		if !strings.EqualFold(entry.Realm, realm) {
			continue
		}
		if len(entry.Components) != 1 || entry.Components[0] == "" || strings.Contains(entry.Components[0], "/") {
			continue
		}
		principal := entry.Components[0] + "@" + strings.ToUpper(entry.Realm)
		if !seen[principal] {
			candidates = append(candidates, principal)
			seen[principal] = true
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf(
			"keytab has no user or host account principals in %s (service principals ignored); "+
				"check --realm or specify --principal explicitly",
			realm,
		)
	}
	return candidates, nil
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
	if outputErr := mail.CheckOutput(nil, o.report, false); outputErr != nil {
		return nil, outputErr //nolint:wrapcheck // Preserve required-output classification before acquiring credentials.
	}
	setupDone := o.report.Measure("AD client setup")
	client, err := adclient.NewAD(settings)
	setupDone()
	session := new(adSession)
	session.client = client
	session.report = o.report

	if client != nil {
		session.closeOwner = client.Close
	}
	defer func() {
		if err != nil {
			err = session.closeFailedAttempt(ctx, err)
		}
	}()
	o.report.Step("AD client configuration", err, "SDK DNS, KDC discovery and verified LDAP TLS configured")
	err = mail.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errADNonCredentialFailure, err)
	}
	session.lease, err = client.Credentials().Acquire(ctx)
	if session.lease != nil {
		session.releaseLease = session.lease.Release
	}
	o.report.Step("Acquire credential lease", err, "credentials acquired")
	err = mail.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return nil, fmt.Errorf("acquire AD credentials: %w: %w", errADCredentialsUnavailable, err)
	}
	session.identity, err = session.lease.Identity()
	o.report.Value("User", session.identity.Principal)
	reportCredentialSource(o.report, session.identity.Source, settings.Credentials)
	o.report.Step("Credential identity", err, fmt.Sprintf("principal=%q realm=%q krb/gssapi source=%q",
		session.identity.Principal, session.identity.Realm, session.identity.Source))
	err = mail.JoinOutput(err, nil, o.report, false)
	if err != nil {
		return nil, fmt.Errorf("credential identity: %w: %w", errADNonCredentialFailure, err)
	}
	if !o.setDefaultFromAD {
		_, err = session.lease.ServiceTicket(ctx, o.spn)
		o.report.Step("SMTP service ticket", err, fmt.Sprintf("SPN=%q", o.spn))
		err = mail.JoinOutput(err, nil, o.report, false)
		if err != nil {
			return nil, fmt.Errorf("get SMTP service ticket: %w: %w", errADNonCredentialFailure, err)
		}
	}
	if err = session.lookupCanonicalMail(ctx, o); err != nil {
		return nil, err
	}
	if outputErr := mail.CheckOutput(nil, o.report, false); outputErr != nil {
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
	mailbox, err := mail.LookupCanonicalMail(ctx, s.client, s.identity, candidates)
	return s.recordCanonicalMail(o, mailbox, err)
}

func (s *adSession) recordCanonicalMail(o operationOptions, mailbox mail.CanonicalMailbox, err error) error {
	s.mail, s.hostWithoutMail = mailbox.Address, mailbox.HostWithoutMail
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
	err = mail.JoinOutput(err, nil, o.report, false)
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
	path := ""
	switch source {
	case kerberos.SourceKeytab:
		path = credentials.Keytab
	case kerberos.SourceCCache:
		path = credentials.CCache
	case kerberos.SourceAuto, kerberos.SourceSSPI, kerberos.SourcePassword:
		// These sources have no selected credential file.
	}
	report.Value("Cred source", string(source))
	report.Value("Cred source path", path)
}

func (s *adSession) Close() error {
	done := s.report.Measure("AD credential cleanup")
	defer done()
	if s.releaseLease != nil {
		s.releaseLease()
	}
	ctx, cancel := context.WithTimeout(context.Background(), adCleanupTimeout)
	defer cancel()
	return s.closeOwner(ctx)
}

func (s *adSession) diagnoseDNS(ctx context.Context, lookupErr error) {
	var receipt *addns.ResolutionError
	if s.report == nil || !errors.As(lookupErr, &receipt) {
		return
	}
	dns, err := s.client.DNS()
	if err != nil {
		s.report.Step("DNS failure diagnostics", err, "")
		return
	}
	dns.Diagnose(ctx, lookupErr)
}

func (s *adSession) closeFailedAttempt(ctx context.Context, err error) error {
	err = mail.JoinOutput(err, nil, s.report, false)
	if s.client != nil {
		if !errors.Is(err, mail.ErrOutputFailed) {
			s.diagnoseDNS(ctx, err)
		}
		closeErr := s.Close()
		s.report.Step("Failed AD attempt cleanup", closeErr, "credential owner closed")
		if closeErr != nil {
			err = errors.Join(err, fmt.Errorf("%w: %w", errADCleanup, closeErr))
		}
	}
	return mail.JoinOutput(err, nil, s.report, false) //nolint:wrapcheck // JoinOutput already preserves causes and output classification.
}
