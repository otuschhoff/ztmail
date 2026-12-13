package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/otuschhoff/ztmail/internal/rfc5322"
)

const (
	defaultSenderDirectoryMode = 0o700
	maxDefaultSenderFileBytes  = 4 << 10
)

func defaultSenderPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user configuration directory: %w", err)
	}
	return filepath.Join(dir, "ztmail", "default-from.txt"), nil
}

func defaultSenderAddress(value string) (string, error) {
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("default sender contains a forbidden control character")
	}
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "@") {
		return "", errors.New("default sender must be a fully qualified mailbox, e.g. user@example.com")
	}
	address, err := rfc5322.EnvelopeAddress(value, "", false)
	if err != nil {
		return "", fmt.Errorf("default sender: %w", err)
	}
	return address, nil
}

func readDefaultSender() (string, error) {
	path, err := defaultSenderPath()
	if err != nil {
		return "", err
	}
	file, err := os.Open(path) // #nosec G304 -- path is the fixed ztmail/default-from.txt under the current user's configuration directory.
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read default sender %q: %w", path, err)
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxDefaultSenderFileBytes+1))
	if combinedErr := errors.Join(readErr, file.Close()); combinedErr != nil {
		return "", fmt.Errorf("read default sender %q: %w", path, combinedErr)
	}
	if len(data) > maxDefaultSenderFileBytes {
		return "", fmt.Errorf("invalid default sender file %q: exceeds %d-byte limit", path, maxDefaultSenderFileBytes)
	}
	value := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	address, err := defaultSenderAddress(value)
	if err != nil {
		return "", fmt.Errorf("invalid default sender file %q: %w", path, err)
	}
	return address, nil
}

func writeDefaultSender(value string) (_ string, err error) {
	address, err := defaultSenderAddress(value)
	if err != nil {
		return "", err
	}
	path, err := defaultSenderPath()
	if err != nil {
		return "", err
	}
	if mkdirErr := os.MkdirAll(filepath.Dir(path), defaultSenderDirectoryMode); mkdirErr != nil {
		return "", fmt.Errorf("create default sender directory: %w", mkdirErr)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".default-from-*")
	if err != nil {
		return "", fmt.Errorf("create default sender file: %w", err)
	}
	tempPath := file.Name()
	defer func() {
		if removeErr := os.Remove(tempPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("remove temporary default sender file: %w", removeErr))
		}
	}()
	_, writeErr := io.WriteString(file, address+"\n")
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if fileErr := errors.Join(writeErr, file.Close()); fileErr != nil {
		return "", fmt.Errorf("write default sender file: %w", fileErr)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return "", fmt.Errorf("replace default sender file: %w", err)
	}
	return path, nil
}

func defaultSenderActionCount(o operationOptions) int {
	count := 0
	for _, selected := range []bool{o.setDefaultFromRequested, o.setDefaultFromAD, o.showDefaultFrom, o.unsetDefaultFrom} {
		if selected {
			count++
		}
	}
	return count
}

func validateDefaultSenderAction(o operationOptions, recipients []string) error {
	if defaultSenderActionCount(o) != 1 {
		return errors.New("default sender set, AD lookup, show and unset actions are mutually exclusive")
	}
	if len(recipients) != 0 || o.testMode || o.testMail || o.debug {
		return errors.New("default sender management does not accept recipients, --test, --testmail or --debug")
	}
	if o.from != "" || o.readHeaders {
		return errors.New("default sender management does not accept -f or -t")
	}
	if o.setDefaultFromAD && o.auth != credentialSourceAuto {
		return errors.New("--set-default-from-ad requires --cred-source auto to permit password fallback")
	}
	return nil
}

func prepareDefaultSenderAction(o *operationOptions, recipients []string) error {
	if err := validateDefaultSenderAction(*o, recipients); err != nil {
		return err
	}
	if !o.setDefaultFromAD {
		return nil
	}
	o.passwordPrompt = true
	return validateOptions(*o)
}

func manageDefaultSender(ctx context.Context, o operationOptions, out, log io.Writer,
	lookup func(context.Context, operationOptions, io.Writer) (string, error),
) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Local management returns the cancellation cause without altering its CLI text.
	}
	if o.showDefaultFrom {
		return showDefaultSender(out)
	}
	if o.unsetDefaultFrom {
		path, err := defaultSenderPath()
		if err != nil {
			return err
		}
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("unset default sender %q: %w", path, removeErr)
		}
		_, err = fmt.Fprintln(out, "Default sender unset.")
		return err //nolint:wrapcheck // Preserve the management output writer's failure without changing CLI diagnostics.
	}
	address := o.setDefaultFrom
	if o.setDefaultFromAD {
		o.passwordPrompt, o.needOwnMail = true, true
		var err error
		address, err = lookup(ctx, o, log)
		if err != nil {
			return fmt.Errorf("look up default sender from AD: %w", err)
		}
	}
	address, err := defaultSenderAddress(address)
	if err != nil {
		return err
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr //nolint:wrapcheck // Preserve the cancellation cause at this command boundary.
	}
	path, err := writeDefaultSender(address)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Saved default sender: %s\nFile: %s\n", address, path)
	return err //nolint:wrapcheck // Preserve the management output writer's failure after the sender has been saved.
}

func showDefaultSender(out io.Writer) error {
	address, err := readDefaultSender()
	if err != nil {
		return err
	}
	if address == "" {
		address = "No default sender configured."
	}
	_, err = fmt.Fprintln(out, address)
	return err //nolint:wrapcheck // Preserve the CLI writer's exact failure without changing output diagnostics.
}

func (deps commandDependencies) lookupDefaultSender(
	ctx context.Context,
	o operationOptions,
	log io.Writer,
) (string, error) {
	if err := validateDNSServers(o.dnsServers); err != nil {
		return "", err
	}
	_, domain, err := deps.discoverHost(ctx, o.domain)
	if err != nil {
		return "", err
	}
	o.domain = domain
	if o.realm == "" {
		o.realm = strings.ToUpper(domain)
	}
	if strings.ContainsAny(o.realm, "\r\n\x00 /@") {
		return "", errors.New("invalid Kerberos realm")
	}
	session, err := deps.openAD(ctx, o)
	if err != nil {
		return "", err
	}
	address := session.mail
	if err := session.Close(); err != nil {
		return "", fmt.Errorf("close AD owner after default sender lookup: %w", err)
	}
	if err := reportCredentialFailures(o, session, log); err != nil {
		return "", err
	}
	if session.hostWithoutMail {
		return "", errors.New("host account has no canonical AD mailbox to save; use --set-default-from ADDRESS")
	}
	return defaultSenderAddress(address)
}

func applyDefaultSender(o operationOptions) (operationOptions, error) {
	if o.from != "" {
		return o, nil
	}
	address, err := readDefaultSender()
	if err != nil {
		return o, err
	}
	o.from = address
	return o, nil
}
