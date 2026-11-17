package main

import (
	"errors"
	"io"
	"log/slog"
	"sync"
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
	if format != "text" && format != "json" {
		return nil, errors.New("--log-format must be text or json")
	}
	var minimum slog.Level
	switch level {
	case "off":
		return nil, nil
	case "debug":
		minimum = slog.LevelDebug
	case "info":
		minimum = slog.LevelInfo
	case "warn":
		minimum = slog.LevelWarn
	case "error":
		minimum = slog.LevelError
	default:
		return nil, errors.New("--log-level must be off, debug, info, warn, or error")
	}
	options := &slog.HandlerOptions{Level: minimum, AddSource: false, ReplaceAttr: nil}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(output, options)), nil
	}
	return slog.New(slog.NewTextHandler(output, options)), nil
}
