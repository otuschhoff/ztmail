package mail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/tblx"
)

// TestReport collects authentication, transport and discovery observations for
// terminal and testmail snapshots. Configure debug/testmail modes before use.
// A successful authentication report does not prove message or mailbox delivery.
type TestReport struct {
	// Preserve per-report render serialization without blocking state observers.
	renderMu          sync.Mutex
	mu                sync.Mutex
	output            io.Writer
	outputErr         error
	outputQueue       []string
	outputActive      chan struct{}
	exchanges         int
	verbose           bool
	color             bool
	rows              []reportRow
	values            map[string]string
	started           time.Time
	snapshotAt        time.Time
	debug             bool
	traces            []observe.TraceEvent
	traceEnds         []time.Time
	testMail          bool
	inventory         []discovery.InventoryEvent
	tlsDetails        []tblx.Row
	tlsCrypto         []tblx.Row
	tlsValidity       []certificateValidity
	tlsStrength       int
	tlsStrengthReason string
	ticketMetadata    kerberos.TicketMetadata
	authentication    AuthenticationResult
	passwordPrompted  bool
	promptDuration    time.Duration
}

type reportRow struct {
	status, step, detail string
}

// NewTestReport starts a report whose output must be a non-nil writer.
// Verbose mode emits live step lines in addition to the final report.
func NewTestReport(output io.Writer, verbose bool) *TestReport {
	color := false
	if file, ok := output.(*os.File); ok {
		color = term.IsTerminal(int(file.Fd())) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	report := new(TestReport)
	report.output = output
	report.verbose = verbose
	report.color = color
	report.started = time.Now()
	report.authentication.Method = AuthGSSAPI
	report.values = map[string]string{reportAuthMethod: "GSSAPI"}
	return report
}

// Line retains significant results and, in verbose mode, queues live output.
// Writer failures are retained for OutputError rather than returned here.
func (r *TestReport) Line(status, step, detail string) {
	if r == nil {
		return
	}
	done := r.Measure("Report output")
	defer done()
	r.mu.Lock()
	if importantResult(status, step) {
		r.rows = append(r.rows, reportRow{status, step, detail})
	}
	drain := false
	if r.verbose {
		drain = r.queueOutputLocked(fmt.Sprintf("[%s] %s: %s\n", status, step, detail))
	}
	r.mu.Unlock()
	if drain {
		r.drainOutput()
	}
}

// OutputError waits for queued output and returns its retained first failure.
// Write callbacks may record state or enqueue finite Line calls, but must not
// call OutputError, Finish or TestMessage, which wait for the active writer.
func (r *TestReport) OutputError() error {
	if r == nil {
		return nil
	}
	for {
		r.mu.Lock()
		active, err := r.outputActive, r.outputErr
		r.mu.Unlock()
		if active == nil {
			return err
		}
		<-active
	}
}

// IssueCheckpoint returns a row boundary for removing a recovered attempt with
// RecoverIssues without erasing observations from other attempts.
func (r *TestReport) IssueCheckpoint() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.rows)
}

// RecoverIssues removes only the resolved attempt range from concise output.
// Verbose output, timing evidence and report-writing failures remain intact.
func (r *TestReport) RecoverIssues(start, end int) {
	if r == nil || r.verbose {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if start < 0 || end <= start || end > len(r.rows) {
		return
	}
	length := len(r.rows) - (end - start)
	copy(r.rows[start:], r.rows[end:])
	clear(r.rows[length:])
	r.rows = r.rows[:length]
}

func importantResult(status, step string) bool {
	if strings.HasPrefix(step, "AD SDK ") || step == "AD exchange" {
		return false
	}
	if step == "DNS" {
		return status == reportStatusFailed
	}
	if status == reportStatusFailed || status == "WARN" || status == "SKIP" {
		return true
	}
	switch step {
	case "Host/domain discovery", "Target configuration", "Message submission", "Borrowed AD owner",
		"Authenticated AD identity", "Credential identity", "Canonical AD mail lookup",
		"SMTP service ticket", "Relay DNS lookup", "SMTP TCP connection", "SMTP STARTTLS",
		"Implicit TLS", "GSSAPI mutual authentication", "GSSAPI SASL negotiation",
		"SMTP AUTH GSSAPI", "SMTP QUIT", "DNS failure diagnostics", "Test":
		return true
	}
	return false
}

// Step records success or failure, updating TLS/authentication summary values
// for recognized steps; failures use the error text instead of detail.
func (r *TestReport) Step(step string, err error, detail string) {
	if r != nil {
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
	}
	if err != nil {
		r.Line(reportStatusFailed, step, err.Error())
	} else {
		r.Line("OK", step, detail)
	}
}

// Operation handles SDK operation observations, omitting routine DNS operations
// from nonverbose output in favor of DNS summaries.
func (r *TestReport) Operation(_ context.Context, event observe.Event) {
	if r == nil {
		return
	}
	if !r.verbose && (strings.HasPrefix(event.Operation, "dns.") || strings.HasPrefix(event.Operation, "addns.")) {
		return
	}
	r.Line(strings.ToUpper(string(event.Outcome)), "AD SDK "+event.Operation, formatDuration(event.Duration))
}

// Exchange counts observed SDK exchanges and reports endpoint evidence.
// An exchange result is not proof of successful authentication.
func (r *TestReport) Exchange(_ context.Context, event observe.ExchangeEvent) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.exchanges++
	r.mu.Unlock()
	if event.Protocol == reportProtocolDNS && !r.verbose {
		return
	}
	r.Line(strings.ToUpper(string(event.Outcome)), "AD exchange", fmt.Sprintf(
		"protocol=%q request=%q server=%q peer=%q transport=%q duration=%s (exchange result, not authentication proof)",
		event.Protocol, event.Request, event.Server, event.Address, event.Transport, formatDuration(event.Duration)))
}

// DNSSummary records a logical DNS lookup outcome, its winner and responders.
// Verbose output additionally includes correlation IDs and response details.
func (r *TestReport) DNSSummary(event dns.SummaryEvent) {
	if r == nil {
		return
	}
	status := reportStatusFailed
	switch event.Outcome {
	case dns.SummaryAnswered:
		status = "OK"
	case dns.SummaryNotFound, dns.SummaryNoData:
		status = "INFO"
	case dns.SummaryFailed, dns.SummaryCanceled, dns.SummaryDeadline:
		status = reportStatusFailed
	}
	winner := "none"
	if event.Winner.Server.IsValid() {
		winner = fmt.Sprintf("%s transport=%s", event.Winner.Server, event.Winner.Transport)
	}
	detail := fmt.Sprintf("name=%q type=%s duration=%s winner=%s servers_queried=%d outcome=%s purpose=%s",
		event.Name, strings.TrimPrefix(event.Type.String(), "Type"), formatDuration(event.Duration), winner,
		event.ServersQueried, event.Outcome, event.Purpose)
	if !event.Winner.Server.IsValid() && len(event.Responses) > 0 {
		responders := make([]string, 0, len(event.Responses))
		for _, response := range event.Responses {
			responders = append(responders, fmt.Sprintf("%s/%s", response.Server, response.Transport))
		}
		detail += " responders=[" + strings.Join(responders, ", ") + "]"
	}
	if r.verbose {
		detail += fmt.Sprintf(" lookup_id=%d question_id=%d operation=%q attempts=%d",
			event.LookupID, event.QuestionID, event.Operation, event.Attempts)
		detail += dnsResponseDetails(event.Responses)
	}
	r.Line(status, "DNS", detail)
}

func dnsResponseDetails(responses []dns.SummaryResponse) string {
	var details strings.Builder
	for _, response := range responses {
		detail := fmt.Sprintf(" response={server=%s peer=%q transport=%s rcode=%s}",
			response.Server, response.Address, response.Transport, response.RCode)
		if len(responses) == 1 {
			return detail
		}
		details.WriteString(detail)
	}
	return details.String()
}

// DNSDiagnostic records supplementary failure-probe evidence without replacing
// the original DNS lookup failure.
func (r *TestReport) DNSDiagnostic(result addns.DiagnosticResult) {
	if r == nil {
		return
	}
	detail := fmt.Sprintf("original_failure=%s", result.Failure)
	if result.Skip != addns.DiagnosticNotSkipped {
		detail += fmt.Sprintf(
			" ran=%t skipped=%s duration=%s",
			result.Ran,
			result.Skip,
			formatDuration(result.Duration),
		)
	} else {
		detail += fmt.Sprintf(" ran=%t outcome=%s server=%s transport=%s duration=%s attempts=%d",
			result.Ran, result.Outcome, result.Server, result.Transport, formatDuration(result.Duration), result.Attempts)
	}
	if r.verbose {
		detail += fmt.Sprintf(" lookup_id=%d question_id=%d original_question_id=%d peer=%q probe_failure=%s",
			result.LookupID, result.QuestionID, result.Original.QuestionID, result.Address, result.ProbeFailure)
	}
	r.Line("INFO", "DNS failure diagnostics", detail+" (supplementary evidence only; original lookup failure retained)")
}

// Finish emits the final report and joins retained output failures into *err.
// Pass a non-nil error pointer; do not call from an active report-writer callback.
func (r *TestReport) Finish(err *error) {
	if r == nil {
		return
	}
	var fallbackErr error
	if err == nil {
		err = &fallbackErr
	}
	r.Line(
		"INFO",
		"Endpoint visibility",
		"Only observed exchanges identify used servers. Cache hits emit no exchange; Windows "+
			"SSPI KDC traffic is OS-managed and not observable.",
	)
	outputErr := r.OutputError()
	r.mu.Lock()
	count := r.exchanges
	testMail := r.testMail
	r.mu.Unlock()
	if outputErr != nil && !errors.Is(*err, outputErr) {
		*err = errors.Join(*err, outputErr)
	}
	detail := fmt.Sprintf("authentication checks completed; %d AD exchanges observed; no email sent", count)
	if testMail {
		detail = fmt.Sprintf(
			"testmail checks completed; %d AD exchanges observed; delivery status shown separately",
			count,
		)
	}
	r.Step("Test", *err, detail)
	latestOutputErr := r.OutputError()
	if latestOutputErr != nil && !errors.Is(*err, latestOutputErr) {
		*err = errors.Join(*err, latestOutputErr)
	}
	if *err != nil {
		failure := "Not completed: " + (*err).Error()
		r.mu.Lock()
		if r.values["Authentication"] == "" {
			r.values["Authentication"] = failure
		}
		r.mu.Unlock()
	}
	r.renderMu.Lock()
	r.mu.Lock()
	var snapshot *TestReport
	if r.outputErr == nil {
		snapshot = r.snapshotLocked(r.snapshotTime())
	}
	r.mu.Unlock()
	drain := false
	if snapshot != nil {
		chunk := snapshot.renderFormat(reportTerminal) + "\n"
		r.mu.Lock()
		drain = r.queueOutputLocked(chunk)
		r.mu.Unlock()
	}
	r.renderMu.Unlock()
	if drain {
		r.drainOutput()
	}
	if outputErr := r.OutputError(); outputErr != nil && !errors.Is(*err, outputErr) {
		*err = errors.Join(*err, outputErr)
	}
}

func (r *TestReport) queueOutputLocked(chunk string) bool {
	if r.outputErr != nil {
		return false
	}
	r.outputQueue = append(r.outputQueue, chunk)
	if r.outputActive != nil {
		return false
	}
	r.outputActive = make(chan struct{})
	return true
}

func (r *TestReport) drainOutput() {
	for {
		r.mu.Lock()
		if r.outputErr != nil || len(r.outputQueue) == 0 {
			clear(r.outputQueue)
			r.outputQueue = nil
			done := r.outputActive
			r.outputActive = nil
			close(done)
			r.mu.Unlock()
			return
		}
		chunk := r.outputQueue[0]
		r.outputQueue[0] = ""
		r.outputQueue = r.outputQueue[1:]
		r.mu.Unlock()

		n, err := io.WriteString(r.output, chunk)
		if err == nil && n != len(chunk) {
			err = io.ErrShortWrite
		}
		if err != nil {
			outputErr := fmt.Errorf("report output: %w", err)
			r.mu.Lock()
			r.outputErr = outputErr
			r.mu.Unlock()
		}
	}
}

func (r *TestReport) snapshotTime() time.Time {
	if !r.snapshotAt.IsZero() {
		return r.snapshotAt
	}
	return time.Now()
}

func (r *TestReport) snapshotLocked(at time.Time) *TestReport {
	snapshot := new(TestReport)
	snapshot.values = maps.Clone(r.values)
	snapshot.rows = slices.Clone(r.rows)
	snapshot.started = r.started
	snapshot.snapshotAt = at
	snapshot.debug = r.debug
	snapshot.verbose = r.verbose
	snapshot.color = r.color
	snapshot.testMail = r.testMail
	snapshot.traces = slices.Clone(r.traces)
	snapshot.traceEnds = slices.Clone(r.traceEnds)
	snapshot.inventory = slices.Clone(r.inventory)
	snapshot.tlsDetails = cloneReportRows(r.tlsDetails)
	snapshot.tlsCrypto = cloneReportRows(r.tlsCrypto)
	snapshot.tlsValidity = slices.Clone(r.tlsValidity)
	snapshot.tlsStrength = r.tlsStrength
	snapshot.tlsStrengthReason = r.tlsStrengthReason
	snapshot.ticketMetadata = r.ticketMetadata
	snapshot.authentication = r.authentication
	snapshot.passwordPrompted = r.passwordPrompted
	snapshot.promptDuration = r.promptDuration

	for i, event := range snapshot.inventory {
		snapshot.inventory[i] = event.Clone()
	}
	if cert := snapshot.authentication.ClientCertificate; cert != nil {
		certCopy := *cert
		snapshot.authentication.ClientCertificate = &certCopy
	}
	return snapshot
}

func cloneReportRows(rows []tblx.Row) []tblx.Row {
	// TLS row cells are immutable scalars; both slice levels need independent ownership.
	rows = slices.Clone(rows)
	for i, row := range rows {
		rows[i] = slices.Clone(row)
	}
	return rows
}

func (r *TestReport) summaryTable() reportTable {
	gssapi := strings.EqualFold(r.values[reportAuthMethod], "GSSAPI")
	keys := []string{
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
		"Total runtime",
	}
	if r.passwordPrompted {
		keys = append(keys, "Execution runtime")
	}
	rows := make([]tblx.Row, 0, len(keys))
	elapsed := r.snapshotTime().Sub(r.started)
	for _, key := range keys {
		rows = append(rows, tblx.Row{key, r.summaryValue(key, gssapi, elapsed)})
	}
	return reportTable{
		configs: []reportColumnConfig{softWrappedReportColumn(reportDetailColumn, reportDetailWidth)},
		rows:    rows,
	}
}

func fileBackedCredentialSource(source string) bool {
	return strings.EqualFold(source, "ccache") ||
		strings.EqualFold(source, "keytab") ||
		strings.EqualFold(source, "pkinit")
}

func (r *TestReport) summaryValue(key string, gssapi bool, elapsed time.Duration) string {
	value := r.values[key]
	if !gssapi && (key == reportUser || key == reportSPN || key == reportCredentialSource) {
		value = "Not applicable (certificate authentication; no Kerberos)"
	}
	if key == reportCredentialSource && fileBackedCredentialSource(value) && r.values["Cred source path"] != "" {
		value += " (" + r.values["Cred source path"] + ")"
	}
	if value == "" {
		value = "Not reached / unavailable"
	}
	if key == "Total runtime" {
		value = formatDuration(elapsed)
	}
	if key == "Execution runtime" {
		value = formatDuration(max(0, elapsed-r.promptDuration))
	}
	return value
}

func (r *TestReport) renderFormat(format reportFormat) string {
	return r.renderTables(format, r.reportTables())
}

type reportTables struct {
	summary, issues, runtime, dcs, timings, tls, authentication, crypto, validity reportTable
}

func (r *TestReport) reportTables() reportTables {
	var tables reportTables
	if r.debug {
		tables = r.debugTables()
	}
	tables.summary, tables.issues = r.summaryTable(), r.issuesTable()
	return tables
}

func (r *TestReport) debugTables() reportTables {
	tables := reportTables{
		runtime: r.runtimeBreakdownTable(), dcs: r.dcObservationTable(),
		tls: r.tlsDetailsTable(), authentication: r.authenticationTable(),
		crypto: r.cryptoTable(), validity: r.validityTable(),

		summary: reportTable{
			header:         nil,
			rows:           nil,
			configs:        nil,
			currentDateUTC: "",
		},
		issues: reportTable{
			header:         nil,
			rows:           nil,
			configs:        nil,
			currentDateUTC: "",
		},
		timings: reportTable{
			header:         nil,
			rows:           nil,
			configs:        nil,
			currentDateUTC: "",
		},
	}
	if r.verbose {
		tables.timings = r.stepTimingsTable()
	}
	return tables
}

func (r *TestReport) renderTables(format reportFormat, tables reportTables) string {
	t := tables.summary
	var result strings.Builder
	result.WriteString(t.render(format, r.color, r.values["AD domain"]))
	// Failures and warnings must remain visible even if authentication succeeded.
	if issues := r.renderIssuesTable(format, tables.issues); issues != "" {
		result.WriteByte('\n')
		result.WriteString(issues)
	}
	if r.debug {
		result.WriteByte('\n')
		result.WriteString(r.renderDebugTables(format, tables))
	}
	if format != reportTerminal {
		return result.String()
	}
	if r.testMail {
		delivery := r.values["Testmail delivery"]
		if delivery == "" {
			delivery = "Not confirmed; consult the error before retrying."
		}
		result.WriteString("\nTestmail delivery: ")
		result.WriteString(delivery)
		return result.String()
	}
	result.WriteString("\nNo email sent.")
	return result.String()
}

func (r *TestReport) issuesTable() reportTable {
	t := reportTable{
		header: tblx.Row{"Check", "Result / details"}, configs: []reportColumnConfig{
			softWrappedReportColumn(1, reportLabelWidth),
			softWrappedReportColumn(reportDetailColumn, reportDetailWidth),
		},
		rows:           nil,
		currentDateUTC: "",
	}
	for _, row := range r.rows {
		if row.status != reportStatusFailed && row.status != "WARN" && row.status != "SKIP" &&
			row.step != "DNS failure diagnostics" {
			continue
		}
		label := "[" + row.status + "] " + row.step
		t.rows = append(t.rows, tblx.Row{label, row.detail})
	}
	return t
}

func (r *TestReport) renderIssues(format reportFormat) string {
	return r.renderIssuesTable(format, r.issuesTable())
}

func (r *TestReport) renderIssuesTable(format reportFormat, t reportTable) string {
	if len(t.rows) == 0 {
		return ""
	}
	if format == reportPlain {
		t.header = nil
	}
	return t.render(format, r.color, r.values["AD domain"])
}
