//go:build linux || darwin

package main

import (
	"errors"
	"os"

	"golang.org/x/term"
)

func openPasswordTerminal() (passwordTerminal, error) { //nolint:ireturn // Platform factory fulfills the injected passwordTerminal capability used by commandDependencies.
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err //nolint:wrapcheck // The password-fallback caller supplies the controlling-terminal error context.
	}
	if !term.IsTerminal(int(tty.Fd())) {
		return nil, errors.Join(errors.New("/dev/tty is not a terminal"), tty.Close())
	}
	return &consoleTerminal{input: tty, output: tty}, nil
}
