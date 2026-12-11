package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/ztmail/internal/mail"
)

func validateAuthenticationFlags(cmd *cobra.Command, o operationOptions) error {
	if cmd.Flags().Changed("insecure-tls-allow-expired-server-cert-for") &&
		o.tlsTrust.ExpiredServerCertificateGrace <= 0 {
		return errors.New(
			"--insecure-tls-allow-expired-server-cert-for requires a positive duration; omit it to disable",
		)
	}
	mode := o.authMethod
	if mode == "" {
		mode = authGSSAPI
	}
	if mode != authGSSAPI && mode != authMTLS && mode != authMTLSExternal {
		return errors.New("--auth must be gssapi, mtls, or mtls-external")
	}
	if mode == authGSSAPI && (o.clientCertPath != "" || o.clientKeyPath != "") {
		return errors.New("GSSAPI cannot include --client-cert or --client-key")
	}
	if err := validateCertificateFlags(cmd, o, mode); err != nil {
		return err
	}
	return validateTrustFlags(cmd, o, mode)
}

func validateCertificateFlags(cmd *cobra.Command, o operationOptions, mode string) error {
	if mode != authGSSAPI {
		for _, flag := range []string{
			"cred-source", keytabFlagName, ccacheFlagName, "pkinit-cert", "pkinit-key", "pkinit-ca",
			"principal", "realm", "spn", "password-prompt", "ldap-ca", "ldap-race-candidates",
			"no-ldap-race", "sendmail-path",
		} {
			if cmd.Flags().Changed(flag) {
				return fmt.Errorf("--auth %s conflicts with explicit --%s", mode, flag)
			}
		}
		if o.clientCertPath == "" || o.clientKeyPath == "" {
			return errors.New("mTLS requires both --client-cert and --client-key")
		}
	}
	return nil
}

func validateTrustFlags(cmd *cobra.Command, o operationOptions, mode string) error {
	if defaultSenderActionCount(o) > 0 {
		for _, flag := range []string{
			"auth", "client-cert", "client-key", "tls-ca", "tls-ca-mode",
			"tls-ca-allow-cert-sha256", "tls-ca-deny-cert-sha256", "tls-ca-allow-spki-sha256", "tls-ca-deny-spki-sha256",
			"insecure-tls-allow-expired-server-cert-for", "insecure-tls-allow-server-certificate-with-unverifiable-issuer",
		} {
			if cmd.Flags().Changed(flag) {
				return fmt.Errorf("local/default sender management cannot include --%s", flag)
			}
		}
	}
	if o.tlsMode == tlsOff && (mode != authGSSAPI || o.tlsCAPath != "" || o.tlsRootMode != "" ||
		len(o.caAllowCert)+len(o.caDenyCert)+len(o.caAllowSPKI)+len(o.caDenySPKI) > 0 ||
		o.tlsTrust.ExpiredServerCertificateGrace != 0 || o.tlsTrust.InsecureAllowUnverifiableIssuer) {
		return errors.New("server TLS authentication/trust options cannot be combined with --tls off")
	}
	return nil
}

func loadAuthenticationOptions(o operationOptions) (operationOptions, error) {
	var err error
	if o.clientCertPath != "" || o.clientKeyPath != "" {
		o.clientCertificate, err = mail.LoadClientCertificate(o.clientCertPath, o.clientKeyPath)
		if err != nil {
			return o, err //nolint:wrapcheck // Certificate loading already identifies the file and operation in CLI diagnostics.
		}
	}
	o.tlsTrust.Mode = mail.RootMode(o.tlsRootMode)
	if o.tlsCAPath != "" {
		o.tlsTrust.Certificates, err = mail.LoadServerCAs(o.tlsCAPath)
		if err != nil {
			return o, err //nolint:wrapcheck // CA loading already identifies the file and operation in CLI diagnostics.
		}
	}
	var selectorErr error
	o.tlsTrust, selectorErr = loadTrustSelectors(o)
	if selectorErr != nil {
		return o, selectorErr
	}
	prepared, err := mail.PrepareAuthentication(
		mail.Config{
			Auth: mail.AuthMode(o.authMethod), ClientCertificate: o.clientCertificate,
			ServerTrust: o.tlsTrust, TLSMode: o.tlsMode,
			Relay:          "",
			Hello:          "",
			SPN:            "",
			From:           "",
			Port:           0,
			Timeout:        0,
			Test:           false,
			TestMail:       false,
			Report:         nil,
			Warning:        nil,
			Logger:         o.logger,
			Authentication: nil,
		},
	)
	if err != nil {
		return o, err //nolint:wrapcheck // Authentication preparation already supplies the CLI diagnostic and error chain.
	}
	o.clientCertificate, o.tlsTrust = prepared.ClientCertificate, prepared.ServerTrust
	o.preparedTrust = prepared
	return o, nil
}

func loadTrustSelectors(o operationOptions) (mail.ServerTrust, error) {
	for _, group := range []struct {
		values []string
		kind   mail.CASelectorKind
		deny   bool
	}{
		{o.caAllowCert, mail.CACertificateSHA256, false},
		{o.caDenyCert, mail.CACertificateSHA256, true},
		{o.caAllowSPKI, mail.CASPKISHA256, false},
		{o.caDenySPKI, mail.CASPKISHA256, true},
	} {
		for _, value := range group.values {
			selector, err := mail.ParseCASelector(group.kind, value)
			if err != nil {
				return o.tlsTrust, err //nolint:wrapcheck // Preserve selector-validation text and identity at the CLI boundary.
			}
			if group.deny {
				o.tlsTrust.Deny = append(o.tlsTrust.Deny, selector)
			} else {
				o.tlsTrust.Allow = append(o.tlsTrust.Allow, selector)
			}
		}
	}
	return o.tlsTrust, nil
}

func runCertificateSubmission(
	ctx context.Context,
	o operationOptions,
	recipients []string,
	message []byte,
	log io.Writer,
) error {
	return systemDependencies().runCertificateSubmission(ctx, o, recipients, message, log)
}

func (deps commandDependencies) runCertificateSubmission(ctx context.Context, o operationOptions, recipients []string, message []byte, log io.Writer) (err error) {
	log = mail.TrackOutput(log)
	accepted := false
	defer func() {
		err = mail.JoinOutput(err, log, o.report, accepted || errors.Is(err, mail.ErrAcceptedOutput))
	}()
	o.report.Value("Authentication method", o.authMethod)
	o.report.Value("Cred source", "TLS client certificate")
	o, message, err = prepareCertificateMessage(o, recipients, message)
	if err != nil {
		return err
	}
	if outputErr := mail.CheckOutput(log, o.report, false); outputErr != nil {
		return outputErr //nolint:wrapcheck // Preserve required-output classification before DNS owner construction and submission.
	}
	var credentials kerberos.Options
	credentials.SourceMethods = []kerberos.Source{}
	credentials.PrincipalMethods = []kerberos.PrincipalMethod{}
	settings, err := adOptionsForCredentials(o, credentials)
	if err != nil {
		return err
	}
	owner, err := deps.newDNSOwner(settings)
	if err != nil {
		return fmt.Errorf("create DNS-only AD owner: %w", err)
	}
	defer func() {
		if closeErr := closeDNSOwner(ctx, owner.Close); closeErr != nil {
			if err != nil || o.testMode {
				err = errors.Join(err, fmt.Errorf("DNS-only owner cleanup: %w", closeErr))
			} else {
				err = reportAcceptedCleanup(log, o.report, "DNS owner", closeErr)
			}
		}
	}()
	err = deps.deliver(ctx, o, recipients, message, owner, log)
	accepted = !o.testMode && (err == nil || errors.Is(err, mail.ErrAcceptedOutput))
	return err
}

func prepareCertificateMessage(o operationOptions, recipients []string, message []byte) (operationOptions, []byte, error) {
	if o.testMode {
		return o, message, nil
	}
	if o.from == "" {
		return o, message, errors.New("mTLS requires -f or a saved default sender; no AD mailbox lookup is performed")
	}
	if len(recipients) == 0 {
		return o, message, errors.New("mTLS requires explicit/header recipients; sender is not a recipient fallback")
	}
	if o.testMail && o.from == "<>" {
		return o, message, errors.New("mTLS testmail requires a non-null sender")
	}
	if !o.testMail {
		var err error
		message, o.from, err = mail.ApplySender(message, o.from, "", o.domain)
		if err != nil {
			return o, message, err //nolint:wrapcheck // Preserve sender-validation diagnostics at the command boundary.
		}
	}
	o.report.Value("Mail (from)", o.from)
	return o, message, nil
}

func closeDNSOwner(ctx context.Context, closeOwner func(context.Context) error) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), adCleanupTimeout)
	defer cancel()
	return closeOwner(cleanup)
}
