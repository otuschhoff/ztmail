package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/ztmail/client"
	"github.com/otuschhoff/ztmail/internal/mail"
	"github.com/otuschhoff/ztmail/internal/rfc5322"
)

func (o operationOptions) tlsFiles() client.TLSFiles {
	return client.TLSFiles{
		ClientCertPath:                  o.clientCertPath,
		ClientKeyPath:                   o.clientKeyPath,
		CAPath:                          o.tlsCAPath,
		RootMode:                        client.RootMode(o.tlsRootMode),
		AllowCertSHA256:                 o.caAllowCert,
		DenyCertSHA256:                  o.caDenyCert,
		AllowSPKISHA256:                 o.caAllowSPKI,
		DenySPKISHA256:                  o.caDenySPKI,
		ExpiredServerCertificateGrace:   o.tlsTrust.ExpiredServerCertificateGrace,
		InsecureAllowUnverifiableIssuer: o.tlsTrust.InsecureAllowUnverifiableIssuer,
	}
}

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
	if err := validateExplicitFlagConflicts(cmd, o, mode); err != nil {
		return err
	}
	return client.ValidateTLSFiles(client.AuthMode(mode), client.TLSMode(o.tlsMode), o.tlsFiles()) //nolint:wrapcheck // Preserve client.ValidateTLSFiles diagnostics.
}

func validateExplicitFlagConflicts(cmd *cobra.Command, o operationOptions, mode string) error {
	if mode != authGSSAPI {
		for _, flag := range [...]string{
			"cred-source", keytabFlagName, ccacheFlagName, "pkinit-cert", "pkinit-key", "pkinit-ca",
			"principal", "realm", "spn", "password-prompt", "ldap-ca", "ldap-race-candidates",
			"no-ldap-race", "sendmail-path",
		} {
			if cmd.Flags().Changed(flag) {
				return fmt.Errorf("--auth %s conflicts with explicit --%s", mode, flag)
			}
		}
	}
	if defaultSenderActionCount(o) > 0 {
		for _, flag := range [...]string{
			"auth", "client-cert", "client-key", "tls-ca", "tls-ca-mode",
			"tls-ca-allow-cert-sha256", "tls-ca-deny-cert-sha256", "tls-ca-allow-spki-sha256", "tls-ca-deny-spki-sha256",
			"insecure-tls-allow-expired-server-cert-for", "insecure-tls-allow-server-certificate-with-unverifiable-issuer",
		} {
			if cmd.Flags().Changed(flag) {
				return fmt.Errorf("local/default sender management cannot include --%s", flag)
			}
		}
	}
	return nil
}

func loadAuthenticationOptions(o operationOptions) (operationOptions, error) {
	if o.authMethod == "" {
		o.authMethod = authGSSAPI
	}
	cert, trust, err := client.LoadAuthConfig(o.tlsFiles())
	if err != nil {
		return o, err //nolint:wrapcheck // Preserve client.LoadAuthConfig file and selector diagnostics.
	}
	o.clientCertificate = cert
	o.tlsTrust = trust
	prepared, err := client.PrepareAuthentication(client.Config{
		Auth:              client.AuthMode(o.authMethod),
		ClientCertificate: o.clientCertificate,
		ServerTrust:       o.tlsTrust,
		TLSMode:           o.tlsMode,
		Logger:            o.logger,
	})
	if err != nil {
		return o, err //nolint:wrapcheck // Authentication preparation already supplies the CLI diagnostic and error chain.
	}
	o.clientCertificate, o.tlsTrust = prepared.ClientCertificate, prepared.ServerTrust
	o.preparedTrust = prepared
	if o.authMethod != authGSSAPI {
		o.noSendmailFallback = true
	}
	return o, nil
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
	settings, err := adOptionsForCredentials(o, client.DNSOnlyCredentials())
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
		message, o.from, err = rfc5322.ApplySender(message, o.from, "", o.domain)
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
