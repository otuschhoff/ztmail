package main

import (
	"io"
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
