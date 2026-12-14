package main

import (
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/otuschhoff/adbind/ad/adcli"
)

type commandLogOutput struct {
	mu     sync.Mutex
	writer io.Writer
}

func (w *commandLogOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writer.Write(p) //nolint:wrapcheck // Preserve the writer contract for both logging and required-output classification.
}

func newCommandLogger(level, format string, output io.Writer) (*slog.Logger, error) {
	logger, err := adcli.NewLogger(level, format, output)
	if err != nil {
		return nil, fmt.Errorf("--log-level/--log-format: %w", err)
	}
	return logger, nil
}
