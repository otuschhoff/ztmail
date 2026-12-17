package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/otuschhoff/adbind/ad/hostinfo"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/ztmail/client"
	"github.com/otuschhoff/ztmail/internal/mail"
	"github.com/otuschhoff/ztmail/internal/rfc5322"
)

const nativeFallbackEnvironment = "ZTMAIL_SENDMAIL_FALLBACK"

func shouldFallbackToSendmail(ctx context.Context, o operationOptions, err error) bool {
	if runtime.GOOS != "linux" || (o.authMethod != "" && o.authMethod != authGSSAPI) ||
		o.noSendmailFallback || o.testMode || o.testMail || o.setDefaultFromAD ||
		os.Getenv(nativeFallbackEnvironment) == "1" || ctx.Err() != nil || hasFallbackBlocker(err) {
		return false
	}
	return errors.Is(err, errADCredentialsUnavailable) ||
		errors.Is(err, hostinfo.ErrHostDomainUnavailable) ||
		errors.Is(err, client.ErrRelayUnavailable)
}

func hasFallbackBlocker(err error) bool {
	for _, blocker := range [...]error{
		context.Canceled,
		client.ErrDeliveryUncertain,
		mail.ErrOutputFailed,
		mail.ErrAcceptedOutput,
		errADCleanup,
		kerberos.ErrClosed,
		kerberos.ErrCapacity,
		kerberos.ErrCredentialsChanged,
		errADNonCredentialFailure,
		errADPasswordFailure,
	} {
		if errors.Is(err, blocker) {
			return true
		}
	}
	return false
}

func findLocalSendmail(candidates []string, currentExecutable string) (string, error) {
	self, err := os.Stat(currentExecutable)
	if err != nil {
		return "", fmt.Errorf("identify current executable: %w", err)
	}
	var failures []error
	for _, candidate := range candidates {
		path, err := filepath.Abs(candidate)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", path, err))
			continue
		}
		if os.SameFile(self, info) {
			failures = append(failures, fmt.Errorf("%s resolves to this executable; refusing recursive fallback", path))
			continue
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			failures = append(failures, fmt.Errorf("%s is not an executable regular file", path))
			continue
		}
		if info.Mode().Perm()&0o002 != 0 {
			failures = append(failures, fmt.Errorf("%s is world-writable; refusing insecure fallback executable", path))
			continue
		}
		return path, nil
	}
	return "", errors.Join(append([]error{errors.New("no usable host sendmail executable")}, failures...)...)
}

func localSendmailPath(override string) (string, error) {
	candidates := []string{"/usr/sbin/sendmail", "/usr/lib/sendmail", "/sbin/sendmail", "/usr/libexec/sendmail"}
	if override != "" {
		candidates = []string{override}
	}
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate current executable: %w", err)
	}
	return findLocalSendmail(candidates, self)
}

func submitLocalSendmail(ctx context.Context, executable, from string, recipients []string, message []byte, log io.Writer) error {
	log = mail.TrackOutput(log)
	if err := mail.CheckOutput(log, nil, false); err != nil {
		return err //nolint:wrapcheck // Preserve required-output classification before starting a non-replayable subprocess.
	}
	if len(recipients) == 0 {
		return errors.New(
			"local sendmail fallback needs recipients in arguments or headers; AD self-recipient lookup is unavailable",
		)
	}
	for _, recipient := range recipients {
		address, err := rfc5322.LocalEnvelopeAddress(recipient)
		if err != nil {
			return fmt.Errorf("native recipient: %w", err)
		}
		if address != recipient {
			return errors.New("native recipient must be a bare mailbox or local alias")
		}
	}
	args := []string{"-i"}
	if from != "" {
		args = append(args, "-f", from)
	}
	args = append(args, "--")
	args = append(args, recipients...)
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), nativeFallbackEnvironment+"=1")
	cmd.Stdin = bytes.NewReader(message)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start host sendmail: %w", err)
	}
	waitErr := cmd.Wait()
	if cmd.ProcessState != nil && cmd.ProcessState.Success() {
		outputErr := mail.CheckOutput(log, nil, true)
		if waitErr != nil && outputErr == nil {
			return fmt.Errorf("%w: host sendmail status: %w", mail.ErrAcceptedOutput, waitErr)
		}
		return mail.JoinOutput(waitErr, log, nil, true) //nolint:wrapcheck // Preserve accepted-output classification so local acceptance is never retried.
	}
	if waitErr != nil {
		return fmt.Errorf("%w: host sendmail failed; do not blindly retry: %w", mail.ErrDeliveryUncertain,
			errors.Join(waitErr, ctx.Err(), mail.CheckOutput(log, nil, false)))
	}
	return nil
}

func sendmailFallback(ctx context.Context, o operationOptions, recipients []string, message []byte, from string, cause error, log io.Writer) error {
	log = mail.TrackOutput(log)
	if err := mail.CheckOutput(log, o.report, false); err != nil {
		return mail.JoinOutput(cause, log, o.report, false) //nolint:wrapcheck // Preserve both the primary failure and required-output classification before fallback.
	}
	if !shouldFallbackToSendmail(ctx, o, cause) {
		return fmt.Errorf("host sendmail fallback is not permitted: %w", cause)
	}
	if from != "" {
		var err error
		message, _, err = rfc5322.ApplySender(message, from, "", o.domain)
		if err != nil {
			return errors.Join(cause, fmt.Errorf("fallback sender: %w", err))
		}
	}
	executable, err := localSendmailPath(o.sendmailPath)
	if err != nil {
		return errors.Join(cause, err)
	}
	reason := "Kerberos credentials or host AD domain unavailable"
	if errors.Is(cause, mail.ErrRelayUnavailable) {
		reason = "Mail relay unreachable"
	}
	if _, err := fmt.Fprintf(log, "Warning: %s; using host sendmail %s.\n", reason, executable); err != nil {
		//nolint:wrapcheck // JoinOutput preserves the contextual fallback error and output classification.
		return mail.JoinOutput(
			errors.Join(cause, fmt.Errorf("report sendmail fallback: %w", err)),
			log,
			o.report,
			false,
		)
	}
	if err := reportPrimaryFailure(log, o, cause); err != nil {
		return err
	}
	if err := mail.CheckOutput(log, o.report, false); err != nil {
		return mail.JoinOutput(cause, log, o.report, false) //nolint:wrapcheck // Preserve both primary/output causes without launching host sendmail after output failure.
	}
	work, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	if err := submitLocalSendmail(work, executable, from, recipients, message, log); err != nil {
		return errors.Join(cause, err)
	}
	if o.verbose {
		if _, err := fmt.Fprintln(log, "Message accepted by host sendmail "+
			"(local acceptance, not mailbox delivery proof)."); err != nil {
			return mail.CheckOutput(log, o.report, true) //nolint:wrapcheck // Preserve accepted-output classification after host sendmail success.
		}
	}
	return mail.CheckOutput(log, o.report, true) //nolint:wrapcheck // Preserve accepted-output classification; delivery has already been accepted locally.
}

func reportPrimaryFailure(log io.Writer, o operationOptions, cause error) error {
	if !o.verbose {
		return nil
	}
	if _, err := fmt.Fprintf(log, "Primary submission failed: %v\n", cause); err != nil {
		//nolint:wrapcheck // JoinOutput preserves the contextual diagnostic error and output classification.
		return mail.JoinOutput(errors.Join(cause, fmt.Errorf("report primary submission failure: %w", err)), log, o.report, false)
	}
	return nil
}
