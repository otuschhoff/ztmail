package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/ztmail/client"
	"github.com/otuschhoff/ztmail/internal/mail"
)

const (
	authGSSAPI       = string(client.AuthGSSAPI)
	authMTLS         = string(client.AuthMTLS)
	authMTLSExternal = string(client.AuthMTLSExternal)
	tlsRequired      = string(client.TLSRequired)
	tlsImplicit      = string(client.TLSImplicit)
	tlsOff           = string(client.TLSOff)
	keytabFlagName   = "keytab"
	ccacheFlagName   = "ccache"

	defaultSMTPPort         = 25
	maxLDAPRaceCandidates   = 8
	defaultOperationTimeout = time.Minute
)

type commandFlags struct {
	domain, realm, relay, hello, spn                      string
	auth, keytab, principal, ccache                       string
	pkinitCert, pkinitKey, pkinitCA                       string
	dnsProbeZone, ldapCA                                  string
	dnsServers                                            []string
	from, fullName, tlsMode                               string
	port                                                  int
	timeout                                               time.Duration
	readHeaders, ignoreDots, verbose                      bool
	passwordPrompt                                        bool
	testMode                                              bool
	testMail                                              bool
	debug                                                 bool
	logLevel, logFormat                                   string
	setDefaultFrom, sendmailPath                          string
	setDefaultFromAD, showDefaultFrom                     bool
	unsetDefaultFrom, noSendmailFallback                  bool
	ldapRaceCandidates                                    int
	noLDAPRace                                            bool
	authMethod                                            string
	clientCertPath, clientKeyPath, tlsCAPath, tlsRootMode string
	expiredServerCertificateGrace                         time.Duration
	allowUnverifiableIssuer                               bool
	caAllowCert, caDenyCert, caAllowSPKI, caDenySPKI      []string
}

type operationOptions struct {
	commandFlags
	setDefaultFromRequested bool
	needOwnMail             bool
	report                  *testReport
	clientCertificate       *tls.Certificate
	tlsTrust                client.ServerTrust
	preparedTrust           client.Config
	logger                  *slog.Logger
}

func main() {
	os.Exit(executeCommand())
}

func executeCommand() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cmd := newCommand()
	cmd.SetArgs(normalizeArgs(os.Args[1:]))
	if err := cmd.ExecuteContext(ctx); err != nil {
		if _, writeErr := fmt.Fprintln(os.Stderr, "ztmail:", err); writeErr != nil {
			return 1
		}
		return 1
	}
	return 0
}

func normalizeArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--" {
			out = append(out, args[len(out):]...)
			return out
		}
		if arg == "-oi" {
			arg = "-i"
		}
		out = append(out, arg)
	}
	return out
}

func newCommand() *cobra.Command {
	return newCommandWithDependencies(systemDependencies())
}

func newCommandWithDependencies(deps commandDependencies) *cobra.Command {
	var flags commandFlags
	var showVersion bool
	cmd := new(cobra.Command)
	cmd.Use = "ztmail [flags] [recipient ...]"
	cmd.Short = "Send an RFC 5322 message from stdin using SMTP and Kerberos GSSAPI"
	cmd.Long = "A sendmail-style submission client. Defaults: mailgw.<host-domain>:25,\nAD realm " +
		"<HOST-DOMAIN>, SMTP service principal smtp/<relay>, required STARTTLS.\n\t\tOn Linux, " +
		"eligible GSSAPI credential or relay DNS/TCP failures can use host sendmail.\nztmail " +
		"has no queue of its own; never blindly retry uncertain submissions."
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.Args = cobra.ArbitraryArgs
	cmd.RunE = func(cmd *cobra.Command, recipients []string) error {
		return deps.execute(cmd, recipients, flags, showVersion)
	}

	registerCommandFlags(cmd, &flags, &showVersion)
	return cmd
}

func (deps commandDependencies) execute(cmd *cobra.Command, recipients []string, flags commandFlags, showVersion bool) error {
	var o operationOptions
	o.commandFlags = flags
	o.tlsTrust = client.ServerTrust{
		ExpiredServerCertificateGrace:   flags.expiredServerCertificateGrace,
		InsecureAllowUnverifiableIssuer: flags.allowUnverifiableIssuer,

		Mode:         "",
		Certificates: nil,
		Allow:        nil,
		Deny:         nil,
	}

	if showVersion {
		version, err := fullVersion()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), version)
		return err //nolint:wrapcheck // Preserve the version-output writer's error unchanged.
	}
	o.setDefaultFromRequested = cmd.Flags().Changed("set-default-from")
	logOutput := &commandLogOutput{writer: cmd.ErrOrStderr()}
	logger, loggerErr := newCommandLogger(o.logLevel, o.logFormat, logOutput)
	if loggerErr != nil {
		return loggerErr
	}
	o.logger = logger
	if logger != nil {
		cmd.SetErr(logOutput)
		logger.DebugContext(cmd.Context(), "command started", slog.String("component", "cli"))
	}
	if err := validateAuthenticationFlags(cmd, o); err != nil {
		return err
	}
	if defaultSenderActionCount(o) > 0 {
		if err := prepareDefaultSenderAction(&o, recipients); err != nil {
			return err
		}
		return manageDefaultSender(cmd.Context(), o, cmd.OutOrStdout(), cmd.ErrOrStderr(), deps.lookupDefaultSender)
	}
	if err := validateOptions(o); err != nil {
		return err
	}
	if o.testMode && len(recipients) != 0 {
		return errors.New("--test does not accept recipients; no email is sent")
	}
	return deps.run(cmd.Context(), o, recipients, cmd.InOrStdin(), cmd.ErrOrStderr())
}

func registerCommandFlags(cmd *cobra.Command, flags *commandFlags, showVersion *bool) {
	registerDiagnosticFlags(cmd, flags, showVersion)
	registerTLSFlags(cmd, flags)
	registerADFlags(cmd, flags)
	registerSubmissionFlags(cmd, flags)
}

func registerDiagnosticFlags(cmd *cobra.Command, flags *commandFlags, showVersion *bool) {
	f := cmd.Flags()
	f.StringVar(&flags.logLevel, "log-level", "off", "Operational logging: off, debug, info, warn, error (stderr; independent of --verbose/--debug)")
	f.StringVar(&flags.logFormat, "log-format", "text", "Operational log format: text or json; prompts and reports retain their existing formats")
	f.BoolVar(
		showVersion,
		"version",
		false,
		"Print semantic version with UTC build time and seven-character commit SHA",
	)
	f.BoolVar(
		&flags.testMode,
		"test",
		false,
		"Report DNS/TLS and selected authentication checks; no stdin, envelope or email",
	)
	f.BoolVar(
		&flags.testMail,
		"testmail",
		false,
		"Send a generated report; GSSAPI defaults to own AD mail, mTLS needs sender/recipients; never read stdin",
	)
	f.BoolVar(
		&flags.debug,
		"debug",
		false,
		"Include observed DC reachability and runtime tables with --test or --testmail",
	)
	f.BoolVarP(
		&flags.verbose,
		"verbose",
		"v",
		false,
		"Print submission status and live detailed --test AD/DNS steps before the summary "+
			"table, without tokens or message content",
	)
}

func registerTLSFlags(cmd *cobra.Command, flags *commandFlags) {
	f := cmd.Flags()
	f.StringVar(&flags.authMethod, "auth", authGSSAPI, "SMTP authentication: gssapi, mtls (TLS certificate only), mtls-external (certificate plus AUTH EXTERNAL)")
	f.StringVar(&flags.clientCertPath, "client-cert", "", "PEM client leaf certificate followed by intermediate certificates")
	f.StringVar(&flags.clientKeyPath, "client-key", "", "Matching unencrypted PEM private key; owner-private on Unix")
	f.StringVar(&flags.tlsCAPath, "tls-ca", "", "PEM SMTP server CA bundle (independent of LDAP and relay client-CA trust)")
	f.StringVar(&flags.tlsRootMode, "tls-ca-mode", "", "SMTP server roots: system, append, replace (default: append with --tls-ca, otherwise system)")
	f.StringArrayVar(&flags.caAllowCert, "tls-ca-allow-cert-sha256", nil, "Allow a server trust anchor by certificate SHA-256 (repeatable)")
	f.StringArrayVar(&flags.caDenyCert, "tls-ca-deny-cert-sha256", nil, "Deny a server chain CA by certificate SHA-256 (repeatable)")
	f.StringArrayVar(&flags.caAllowSPKI, "tls-ca-allow-spki-sha256", nil, "Allow a server trust anchor by public-key SHA-256 (repeatable)")
	f.StringArrayVar(&flags.caDenySPKI, "tls-ca-deny-spki-sha256", nil, "Deny a server chain CA by public-key SHA-256 (repeatable)")
	f.DurationVar(&flags.expiredServerCertificateGrace, "insecure-tls-allow-expired-server-cert-for", 0, "INSECURE: server leaf expiry grace, e.g. 168h; requires replace roots on Windows/macOS")
	f.BoolVar(&flags.allowUnverifiableIssuer, "insecure-tls-allow-server-certificate-with-unverifiable-issuer", false, "INSECURE: permit a signature-valid supplied server path to an untrusted anchor; other checks remain required")
	f.StringVar(&flags.tlsMode, "tls", tlsRequired, "TLS mode: required (STARTTLS), implicit, off (no confidentiality)")
}

func registerADFlags(cmd *cobra.Command, flags *commandFlags) {
	f := cmd.Flags()
	f.StringVar(&flags.domain, "domain", "", "Override the host DNS domain")
	f.StringVar(&flags.realm, "realm", "", "Kerberos realm (default: uppercase host domain)")
	f.StringVar(&flags.relay, "relay", "", "SMTP relay hostname (default: mailgw.<host-domain>)")
	f.IntVar(&flags.port, "port", defaultSMTPPort, "SMTP port; use 465 with --tls implicit")
	f.StringVar(&flags.hello, "hostname", "", "EHLO hostname (default: discovered host FQDN)")
	f.StringVar(&flags.spn, "spn", "", "Override the service principal, e.g. smtp/mailgw.example.com")
	f.StringVar(&flags.auth, "cred-source", credentialSourceAuto, "Credential source: auto, keytab, ccache, sspi, pkinit")
	f.BoolVar(
		&flags.passwordPrompt,
		"password-prompt",
		false,
		"In auto mode, prompt for principal/password only after keytab, pkinit, cache, and SSPI fail",
	)
	f.StringVar(&flags.keytab, keytabFlagName, "", "Kerberos keytab file")
	f.StringVar(&flags.pkinitCert, "pkinit-cert", "", "PEM client certificate chain for Kerberos PKINIT TGT acquisition")
	f.StringVar(&flags.pkinitKey, "pkinit-key", "", "Matching owner-private PEM key for Kerberos PKINIT TGT acquisition")
	f.StringVar(&flags.pkinitCA, "pkinit-ca", "", "Additional trusted CA bundle for verifying the KDC certificate during PKINIT")
	f.StringVar(
		&flags.principal,
		"principal",
		"",
		"Require this identity; otherwise try user/host account names from the keytab (not "+
			"SPNs) or use the cache/SSPI identity",
	)
	f.StringVar(
		&flags.ccache,
		ccacheFlagName,
		"",
		"FILE credential cache (default on Linux: KRB5CCNAME or /tmp/krb5cc_<uid>)",
	)
	f.StringSliceVar(
		&flags.dnsServers,
		"dns-server",
		nil,
		"Numeric DNS bootstrap server(s), IP or IP:port (default: adclient OS discovery)",
	)
	f.StringVar(
		&flags.dnsProbeZone,
		"dns-probe-zone",
		"example.com",
		"External zone for optional --test/--testmail DNS failure diagnostics (not probed on success)",
	)
	f.StringVar(&flags.ldapCA, "ldap-ca", "", "Additional trusted CA bundle for verified AD LDAP TLS")
	f.IntVar(
		&flags.ldapRaceCandidates,
		"ldap-race-candidates",
		maxLDAPRaceCandidates,
		"Maximum DCs raced immediately for canonical LDAP mail lookup (1-8)",
	)
	f.BoolVar(&flags.noLDAPRace, "no-ldap-race", false, "Disable LDAP read racing; use ordinary AD server selection")
}

func registerSubmissionFlags(cmd *cobra.Command, flags *commandFlags) {
	f := cmd.Flags()
	f.StringVarP(
		&flags.from,
		"from",
		"f",
		"",
		"Override envelope sender and From header (default: saved sender, then canonical AD "+
			"mail); <> keeps null envelope and original headers",
	)
	f.StringVar(
		&flags.setDefaultFrom,
		"set-default-from",
		"",
		"Save a fully qualified default sender in the user OS config directory; do not send mail",
	)
	f.BoolVar(
		&flags.setDefaultFromAD,
		"set-default-from-ad",
		false,
		"Look up and save canonical AD mail once; prompt for a password if existing credentials fail; do not send mail",
	)
	f.BoolVar(
		&flags.showDefaultFrom,
		"show-default-from",
		false,
		"Print the saved default sender; do not read message input or contact AD",
	)
	f.BoolVar(&flags.unsetDefaultFrom, "unset-default-from", false, "Remove the saved default sender; do not send mail")
	f.BoolVar(
		&flags.noSendmailFallback,
		"no-sendmail-fallback",
		false,
		"Disable Linux local-sendmail fallback when credentials or relay reachability are unavailable",
	)
	f.StringVar(
		&flags.sendmailPath,
		"sendmail-path",
		"",
		"Linux fallback sendmail executable (default: standard system locations; never this executable)",
	)
	f.StringVarP(&flags.fullName, "full-name", "F", "", "Accepted for compatibility; does not rewrite message headers")
	f.BoolVarP(
		&flags.readHeaders,
		"read-recipients",
		"t",
		false,
		"Add To/Cc/Bcc recipients (latest Resent block if present)",
	)
	f.BoolVarP(&flags.ignoreDots, "ignore-dots", "i", false, "Do not terminate stdin at a line containing only a dot")
	f.DurationVar(
		&flags.timeout,
		"timeout",
		defaultOperationTimeout,
		"AD/SMTP timeout; per stage with --password-prompt (excludes message and credential input)",
	)
}

func validateOptions(o operationOptions) error {
	if o.authMethod != "" && o.authMethod != authGSSAPI && o.authMethod != authMTLS &&
		o.authMethod != authMTLSExternal {
		return errors.New("--auth must be gssapi, mtls, or mtls-external")
	}
	if o.ldapRaceCandidates < 1 || o.ldapRaceCandidates > maxLDAPRaceCandidates {
		return errors.New("--ldap-race-candidates must be between 1 and 8")
	}
	if strings.ContainsAny(o.realm, "\r\n\x00 /@") {
		return errors.New("invalid Kerberos realm")
	}
	if strings.ContainsAny(o.spn, "\r\n\x00") {
		return errors.New("invalid service principal")
	}
	if err := validateTargetNames(o); err != nil {
		return err
	}
	return validateSubmissionOptions(o)
}

func validateTargetNames(o operationOptions) error {
	for _, target := range []struct{ flag, value string }{{"relay", o.relay}, {"hostname", o.hello}} {
		if target.value == "" {
			continue
		}
		if _, err := dns.NormalizeHostname(target.value); err != nil {
			return fmt.Errorf("invalid --%s: %w", target.flag, err)
		}
	}
	return nil
}

func validateSubmissionOptions(o operationOptions) error {
	if o.sendmailPath != "" && o.noSendmailFallback {
		return errors.New("--sendmail-path conflicts with --no-sendmail-fallback")
	}
	if o.testMode && o.testMail {
		return errors.New("--test and --testmail are mutually exclusive")
	}
	if o.debug && !o.testMode && !o.testMail {
		return errors.New("--debug requires --test or --testmail")
	}
	if o.port < 1 || o.port > 65535 {
		return errors.New("--port must be between 1 and 65535")
	}
	if o.timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	switch o.tlsMode {
	case tlsRequired, tlsImplicit, tlsOff:
	default:
		return errors.New("--tls must be required, implicit, or off")
	}
	switch o.auth {
	case credentialSourceAuto, credentialSourceKeytab, credentialSourceCCache, credentialSourceSSPI, credentialSourcePKINIT:
	default:
		return errors.New("--cred-source must be auto, keytab, ccache, sspi, or pkinit")
	}
	return validateCredentialOptions(o)
}

func validateCredentialOptions(o operationOptions) error {
	if o.passwordPrompt && o.auth != credentialSourceAuto {
		return errors.New(
			"--password-prompt requires --cred-source auto; explicit credential backends do not fall back",
		)
	}
	if err := validatePKINITOptions(o); err != nil {
		return err
	}
	if o.keytab != "" && o.ccache != "" && !o.passwordPrompt {
		return errors.New("--keytab and --ccache are mutually exclusive")
	}
	if o.auth == credentialSourceKeytab && o.keytab == "" {
		return errors.New("--cred-source keytab requires --keytab")
	}
	if o.keytab != "" && o.auth != credentialSourceAuto && o.auth != credentialSourceKeytab {
		return errors.New("--keytab conflicts with the selected --cred-source backend")
	}
	if o.ccache != "" && o.auth != credentialSourceAuto && o.auth != credentialSourceCCache {
		return errors.New("--ccache conflicts with the selected --cred-source backend")
	}
	return validateDNSServers(o.dnsServers)
}

func validatePKINITOptions(o operationOptions) error {
	hasCert, hasKey := o.pkinitCert != "", o.pkinitKey != ""
	if hasCert != hasKey {
		return errors.New("--pkinit-cert and --pkinit-key must be specified together")
	}
	if o.pkinitCA != "" && !hasCert {
		return errors.New("--pkinit-ca requires --pkinit-cert and --pkinit-key")
	}
	if o.auth == credentialSourcePKINIT && !hasCert {
		return errors.New("--cred-source pkinit requires --pkinit-cert and --pkinit-key")
	}
	if (hasCert || o.pkinitCA != "") && o.auth != credentialSourceAuto && o.auth != credentialSourcePKINIT {
		return errors.New("--pkinit-cert/--pkinit-key/--pkinit-ca conflict with the selected --cred-source backend")
	}
	if hasCert && !o.passwordPrompt && (o.keytab != "" || o.ccache != "") {
		return errors.New("--pkinit-cert/--pkinit-key cannot be combined with --keytab or --ccache without --password-prompt")
	}
	return nil
}

func (deps commandDependencies) run(ctx context.Context, o operationOptions, recipients []string, in io.Reader, log io.Writer) (err error) {
	log = mail.TrackOutput(log)
	accepted := false
	defer func() {
		err = mail.JoinOutput(err, log, o.report, accepted || errors.Is(err, mail.ErrAcceptedOutput))
	}()
	if dnsErr := validateDNSServers(o.dnsServers); dnsErr != nil {
		return dnsErr
	}
	parentCtx := ctx
	o, err = applyDefaultSender(o)
	if err != nil {
		return err
	}
	o, err = prepareAuthenticationOptions(o)
	if err != nil {
		return err
	}
	if o.testMode || o.testMail {
		o = initializeSubmissionReport(o, log)
		defer o.report.Finish(&err)
		reportSubmissionMode(o)
	}
	if outputErr := mail.CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr //nolint:wrapcheck // Preserve required-output classification before discovery or submission.
	}
	hostDone := o.report.Measure("Host/domain discovery")
	host, domain, err := deps.discoverHost(ctx, o.domain)
	hostDone()
	o.report.Value("Hostname", host)
	o.report.Value("AD domain", domain)
	o.report.Step("Host/domain discovery", err, fmt.Sprintf("host=%q AD domain=%q", host, domain))
	if outputErr := mail.CheckOutput(log, o.report, false); outputErr != nil {
		return mail.JoinOutput(err, log, o.report, false) //nolint:wrapcheck // Preserve discovery and output causes together to prohibit fallback after output failure.
	}
	if err != nil {
		return deps.fallbackHostDiscovery(parentCtx, o, recipients, in, log, err)
	}
	prepared, err := prepareSubmission(ctx, o, host, domain, recipients, in, log)
	if err != nil {
		return err
	}
	o = prepared.options

	if !o.passwordPrompt {
		work, cancel := context.WithTimeout(ctx, o.timeout)
		defer cancel()
		ctx = work
	}
	if o.authMethod != authGSSAPI {
		err = deps.runCertificateSubmission(ctx, o, prepared.recipients, prepared.message, log)
	} else {
		err = deps.runGSSAPISubmission(parentCtx, ctx, prepared, log)
	}
	accepted = !o.testMode && (err == nil || errors.Is(err, mail.ErrAcceptedOutput))
	return err
}

func prepareAuthenticationOptions(o operationOptions) (operationOptions, error) {
	if o.authMethod == "" {
		o.authMethod = authGSSAPI
	}
	prepared, err := loadAuthenticationOptions(o)
	if err != nil {
		return prepared, err
	}
	if prepared.authMethod != authGSSAPI {
		prepared.noSendmailFallback = true
	}
	return prepared, nil
}

func initializeSubmissionReport(o operationOptions, log io.Writer) operationOptions {
	o.report = newTestReport(log, o.verbose)
	o.report.AuthenticationMethod(mail.AuthMode(o.authMethod))
	if o.testMail {
		o.report.EnableTestMail()
	}
	if o.debug {
		o.report.EnableDebug()
	}
	return o
}

func reportSubmissionMode(o operationOptions) {
	if o.testMail {
		o.report.Line("INFO", "Message submission", "generated diagnostic email; stdin is not read")
		return
	}
	o.report.Line("INFO", "Message submission", "disabled; stdin is not read and MAIL FROM, RCPT TO, DATA are not sent")
}

func (deps commandDependencies) fallbackHostDiscovery(ctx context.Context, o operationOptions, recipients []string, in io.Reader, log io.Writer, cause error) error {
	if !shouldFallbackToSendmail(ctx, o, cause) {
		return cause
	}
	message, localRecipients, err := prepareLocalMessageContext(ctx, in, recipients, o.readHeaders, o.ignoreDots)
	if err != nil {
		return err
	}
	return deps.fallback(ctx, o, localRecipients, message, o.from, cause, log)
}

func testmailRecipients(
	recipients []string,
	canonical, configuredFrom, domain string,
	hostWithoutMail bool,
) ([]string, error) {
	if hostWithoutMail {
		if configuredFrom == "" || configuredFrom == "<>" {
			return nil, errors.New(
				"host account has no canonical AD mailbox; testmail requires a non-null -f address or saved default sender",
			)
		}
		address, err := mail.EnvelopeAddress(configuredFrom, domain, false)
		if err != nil {
			return nil, fmt.Errorf("host testmail sender: %w", err)
		}
		if len(recipients) == 0 {
			recipients = []string{address}
		}
	}
	return mail.RecipientFallback(recipients, canonical, domain) //nolint:wrapcheck // Preserve the shared recipient validator's command-facing diagnostic text.
}
