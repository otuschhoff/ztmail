package mail

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

const (
	reportAuthMethod       = "Authentication method"
	reportCredentialSource = "Cred source"
	reportUser             = "User"
	reportSPN              = "SPN"
	reportStatusFailed     = "FAIL"
)

// Reporter receives diagnostic events, timing measurements, and authentication
// evidence during SMTP delivery or verification probes.
//
//nolint:interfacebloat // Decouples SMTP transport observation from the CLI tblx/x/term report implementation.
type Reporter interface {
	Line(status, step, detail string)
	Step(step string, err error, detail string)
	Value(key, value string)
	Measure(step string) func()
	AuthenticationMethod(method AuthMode)
	AuthenticationResult(result AuthenticationResult)
	TLS(state tls.ConnectionState)
	KerberosTicket(metadata kerberos.TicketMetadata)
	TestMessage(from string, recipients []string) ([]byte, error)
	OutputError() error
	Verbose() bool
}

type noopReporter struct{}

func noopReporterMeasure() {}

func (noopReporter) Line(string, string, string)               {}
func (noopReporter) Step(string, error, string)                {}
func (noopReporter) Value(string, string)                      {}
func (noopReporter) Measure(string) func()                     { return noopReporterMeasure }
func (noopReporter) AuthenticationMethod(AuthMode)             {}
func (noopReporter) AuthenticationResult(AuthenticationResult) {}
func (noopReporter) TLS(tls.ConnectionState)                   {}
func (noopReporter) KerberosTicket(kerberos.TicketMetadata)    {}
func (noopReporter) TestMessage(string, []string) ([]byte, error) {
	return nil, errors.New("testmail report is required")
}
func (noopReporter) OutputError() error { return nil }
func (noopReporter) Verbose() bool      { return false }

//nolint:ireturn // Returns Reporter or noopReporter to keep nil-safe calls concise.
func reportOrNoop(r Reporter) Reporter {
	if r == nil {
		return noopReporter{}
	}
	return r
}

type plainReportRow struct {
	status, step, detail string
}

// PlainReport is a lightweight, zero-dependency [Reporter] used by library
// [client.Client.Test] probes and internal transport tests.
type PlainReport struct {
	mu             sync.Mutex
	output         io.Writer
	outputErr      error
	verbose        bool
	started        time.Time
	rows           []plainReportRow
	values         map[string]string
	measured       map[string]int
	authentication AuthenticationResult
}

// NewPlainReport creates a lightweight plain-text [Reporter] writing to output.
func NewPlainReport(output io.Writer, verbose bool) *PlainReport {
	if output == nil {
		output = io.Discard
	}
	return &PlainReport{
		output:         output,
		verbose:        verbose,
		started:        time.Now(),
		values:         map[string]string{reportAuthMethod: "GSSAPI"},
		measured:       make(map[string]int),
		authentication: AuthenticationResult{Method: AuthGSSAPI},
	}
}

func (r *PlainReport) writeOutput(chunk string) {
	if r.outputErr != nil {
		return
	}
	n, err := io.WriteString(r.output, chunk)
	if err == nil && n != len(chunk) {
		err = io.ErrShortWrite
	}
	if err != nil {
		r.outputErr = fmt.Errorf("report output: %w", err)
	}
}

// Verbose reports whether live step lines are emitted during execution.
func (r *PlainReport) Verbose() bool {
	return r != nil && r.verbose
}

// OutputError returns the first retained output write failure.
func (r *PlainReport) OutputError() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.outputErr
}

// Line records a diagnostic step and, in verbose mode, writes it immediately.
func (r *PlainReport) Line(status, step, detail string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows = append(r.rows, plainReportRow{status: status, step: step, detail: detail})
	if r.verbose {
		r.writeOutput(fmt.Sprintf("[%s] %s: %s\n", status, step, detail))
	}
}

// Step records step success or failure and updates summary values.
func (r *PlainReport) Step(step string, err error, detail string) {
	if r == nil {
		return
	}
	switch step {
	case "SMTP STARTTLS", "Implicit TLS":
		value := detail
		if err != nil {
			value = "FAILED: " + err.Error()
		}
		r.Value("Transport security", value)
	case "SMTP AUTH GSSAPI", "SMTP AUTH EXTERNAL":
		value := "OK"
		if err != nil {
			value = "FAILED: " + err.Error()
		}
		r.Value("Authentication", value)
	}
	if err != nil {
		r.Line(reportStatusFailed, step, err.Error())
		return
	}
	r.Line("OK", step, detail)
}

// Value records a named summary field.
func (r *PlainReport) Value(key, value string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values[key] = value
}

// Measure records completed step invocations on PlainReport.
func (r *PlainReport) Measure(step string) func() {
	if r == nil {
		return noopReporterMeasure
	}
	return func() {
		r.mu.Lock()
		r.measured[step]++
		r.mu.Unlock()
	}
}

// AuthenticationMethod sets the reported authentication method.
func (r *PlainReport) AuthenticationMethod(method AuthMode) {
	if r == nil {
		return
	}
	if method == "" {
		method = AuthGSSAPI
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.authentication.Method = method
	if method == AuthGSSAPI {
		r.values[reportAuthMethod] = "GSSAPI"
		return
	}
	r.values[reportAuthMethod] = string(method)
	for _, key := range [...]string{reportUser, reportSPN, reportCredentialSource} {
		r.values[key] = "Not applicable (certificate authentication; no Kerberos)"
	}
}

// AuthenticationResult records TLS and SMTP authentication evidence.
func (r *PlainReport) AuthenticationResult(result AuthenticationResult) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.authentication = result
	if result.Method != AuthGSSAPI {
		previous := r.values["Authentication"]
		r.values[reportAuthMethod] = string(result.Method)
		switch {
		case result.SMTPAuthConfirmed:
			r.values["Authentication"] = "OK (SMTP AUTH EXTERNAL confirmed)"
		case result.Method == AuthMTLS && result.ClientCertificatePresented:
			r.values["Authentication"] = "Certificate presented; no SMTP AUTH; relay authorization not independently confirmed"
		case result.ClientCertificatePresented:
			r.values["Authentication"] = "Certificate presented; SMTP AUTH not confirmed"
		default:
			r.values["Authentication"] = "Client certificate not presented; SMTP AUTH not confirmed"
		}
		if strings.HasPrefix(previous, "FAILED:") {
			r.values["Authentication"] = previous + "; " + r.values["Authentication"]
		}
		policy := result.ServerVerification
		if result.TLSEstablished && (policy.ExpiryExceptionUsed || policy.IssuerExceptionUsed) {
			r.values["Transport security"] = fmt.Sprintf(
				"WARNING: TLS established under explicit exceptions (expired leaf=%t; untrusted "+
					"issuer=%t); not strict verification",
				policy.ExpiryExceptionUsed,
				policy.IssuerExceptionUsed,
			)
		}
	}
}

// TLS records basic transport TLS status.
func (r *PlainReport) TLS(state tls.ConnectionState) {
	if r == nil {
		return
	}
	r.Value("Transport security", "OK ("+tls.VersionName(state.Version)+")")
}

// KerberosTicket is a no-op for PlainReport.
func (*PlainReport) KerberosTicket(kerberos.TicketMetadata) {}

// TestMessage builds a minimal RFC 5322 diagnostic message for plain-report tests.
func (r *PlainReport) TestMessage(from string, recipients []string) ([]byte, error) {
	if r == nil {
		return nil, errors.New("testmail report is required")
	}
	if err := r.OutputError(); err != nil {
		return nil, err
	}
	if from == "" {
		return nil, errors.New("testmail From is required")
	}
	if len(recipients) == 0 {
		return nil, errors.New("testmail requires a recipient")
	}
	return []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: ztmail diagnostic test\r\n\r\nDiagnostic test message.\r\n",
		from, strings.Join(recipients, ", "))), nil
}

// Finish writes the plain-text summary and issues report and joins any output
// error into *err.
func (r *PlainReport) Finish(err *error) {
	if r == nil {
		return
	}
	var fallbackErr error
	if err == nil {
		err = &fallbackErr
	}
	if outErr := r.OutputError(); outErr != nil && !errors.Is(*err, outErr) {
		*err = errors.Join(*err, outErr)
	}
	r.Step("Test", *err, "authentication checks completed; no email sent")
	if outErr := r.OutputError(); outErr != nil && !errors.Is(*err, outErr) {
		*err = errors.Join(*err, outErr)
	}
	r.mu.Lock()
	if *err != nil && r.values["Authentication"] == "" {
		r.values["Authentication"] = "Not completed: " + (*err).Error()
	}
	r.writeOutput(r.formatSummaryLocked())
	outErr := r.outputErr
	r.mu.Unlock()
	if outErr != nil && !errors.Is(*err, outErr) {
		*err = errors.Join(*err, outErr)
	}
}

func (r *PlainReport) formatSummaryLocked() string {
	var out strings.Builder
	for _, key := range [...]string{
		"Hostname",
		"Target relay",
		"AD domain",
		reportUser,
		"Mail (from)",
		reportCredentialSource,
		reportAuthMethod,
		reportSPN,
		"Transport security",
		"Authentication",
	} {
		value := r.values[key]
		if value == "" {
			value = "Not reached / unavailable"
		}
		fmt.Fprintf(&out, "%s: %s\n", key, value)
	}
	fmt.Fprintf(&out, "Total runtime: %s\n", time.Since(r.started).Round(time.Millisecond))
	for _, row := range r.rows {
		if row.status == reportStatusFailed || row.status == "WARN" || row.status == "SKIP" {
			fmt.Fprintf(&out, "[%s] %s: %s\n", row.status, row.step, row.detail)
		}
	}
	out.WriteString("No email sent.\n")
	return out.String()
}
