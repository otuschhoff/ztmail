package mail

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

func smtpLogger(o options) *slog.Logger {
	if o.logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	method := o.auth
	if method == "" {
		method = AuthGSSAPI
	}
	return o.logger.With(
		slog.String("component", "smtp"),
		slog.String("relay", o.relay),
		slog.Int("port", o.port),
		slog.String("auth", string(method)),
		slog.String("tls_mode", o.tlsMode),
		slog.Bool("probe", o.testMode),
	)
}

func logSMTPOutcome(ctx context.Context, logger *slog.Logger, started time.Time, probe, accepted bool, err error) {
	if logger == nil {
		return
	}
	level, outcome := slog.LevelInfo, "completed"
	switch {
	case errors.Is(err, ErrDeliveryUncertain):
		level, outcome = slog.LevelWarn, "uncertain"
	case accepted && err != nil:
		level, outcome = slog.LevelWarn, "accepted_with_error"
		if errors.Is(err, ErrAcceptedOutput) {
			outcome = "accepted_output_failed"
		}
	case err != nil:
		// The caller owns actionable error reporting; do not log error chains or peer replies.
		level, outcome = slog.LevelDebug, "failed"
	case probe:
		outcome = "probe_succeeded"
	case accepted:
		outcome = "accepted"
	}
	logger.LogAttrs(ctx, level, "SMTP operation finished",
		slog.String("outcome", outcome),
		slog.Bool("accepted", accepted),
		slog.Duration("duration", time.Since(started)),
	)
}

func logRelayLookup(ctx context.Context, logger *slog.Logger, addressCount int, err error) {
	if logger != nil {
		logger.DebugContext(ctx, "relay lookup finished",
			slog.Bool("success", err == nil && addressCount != 0),
			slog.Int("address_count", addressCount),
		)
	}
}
