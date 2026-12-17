package report

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestDNSFailureDiagnosticReport(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		for _, skip := range []addns.DiagnosticSkipReason{addns.DiagnosticNotSkipped, addns.DiagnosticDeadline} {
			t.Run(fmt.Sprintf("%v/%s", verbose, skip), func(t *testing.T) {
				var output bytes.Buffer
				report := NewTestReport(&output, verbose)
				report.DNSDiagnostic(addns.DiagnosticResult{
					LookupID: 1, QuestionID: 2, Failure: addns.FailureSERVFAIL, Skip: skip,
					Ran: skip == addns.DiagnosticNotSkipped, Outcome: addns.DiagnosticNoData,
					Server: netip.MustParseAddrPort("192.0.2.10:53"), Transport: "udp",
					Address: "192.0.2.10:53", Duration: 12 * time.Millisecond, Attempts: 1,
				})
				if !verbose {
					var err error
					report.Finish(&err)
					if err != nil {
						t.Fatal(err)
					}
				}
				text := output.String()
				for _, want := range []string{
					"[INFO] DNS failure diagnostics", "original_failure=servfail",
					"duration=12.0ms", "original", "retained",
				} {
					if !strings.Contains(text, want) {
						t.Errorf("missing %q:\n%s", want, text)
					}
				}
				if strings.Contains(text, "lookup_id=1") != verbose || strings.Contains(text, `peer=`) != verbose {
					t.Fatalf("incorrect diagnostic verbosity:\n%s", text)
				}
				if skip == addns.DiagnosticNotSkipped {
					for _, want := range []string{"ran=true", "outcome=probe_no_data", "server=192.0.2.10:53", "transport=udp"} {
						if !strings.Contains(text, want) {
							t.Fatalf("missing actual probe evidence %q:\n%s", want, text)
						}
					}
				} else if !strings.Contains(text, "ran=false skipped=deadline") || strings.Contains(text, "outcome=") {
					t.Fatalf("skip reported as probe:\n%s", text)
				}
			})
		}
	}
}

func dnsSummaryFixture() dns.SummaryEvent {
	response := dns.SummaryResponse{
		Server: netip.MustParseAddrPort("192.0.2.10:5353"), Address: "192.0.2.10:5353",
		Transport: "udp", RCode: dnsmessage.RCodeSuccess,
	}
	return dns.SummaryEvent{
		LookupID: 10, QuestionID: 11, Operation: "lookup_srv", Purpose: dns.PurposeDiscovery,
		Name: "_ldap._tcp.corp.example.", Type: dnsmessage.TypeSRV, Duration: 42 * time.Millisecond,
		Outcome: dns.SummaryAnswered, Winner: response, Responses: []dns.SummaryResponse{response},
		ServersQueried: 3, Attempts: 4,
	}
}

func TestDNSSummaryExactDetail(t *testing.T) {
	const summaryStep = "DNS"
	const summaryTCP = "tcp"
	const prefix = "name=\"_ldap._tcp.corp.example.\" type=SRV duration=42.0ms winner="
	const suffix = " servers_queried=3 outcome=failed purpose=discovery"
	const verboseFields = " lookup_id=10 question_id=11 operation=\"lookup_srv\" attempts=4"
	const firstResponse = " response={server=192.0.2.10:5353 peer=\"192.0.2.10:5353\"" +
		" transport=udp rcode=RCodeSuccess}"
	const secondResponse = " response={server=[2001:db8::10]:5353 peer=\"quoted\\\"\\npeer\"" +
		" transport=tcp rcode=RCodeNameError}"
	for _, verbose := range []bool{false, true} {
		for _, winner := range []bool{false, true} {
			t.Run(fmt.Sprintf("verbose=%t/winner=%t", verbose, winner), func(t *testing.T) {
				event := dnsSummaryFixture()
				event.Outcome = dns.SummaryFailed
				second := event.Winner
				second.Server = netip.MustParseAddrPort("[2001:db8::10]:5353")
				second.Address, second.Transport, second.RCode = "quoted\"\npeer", summaryTCP, dnsmessage.RCodeNameError
				event.Responses = append(event.Responses, second)
				selected := "192.0.2.10:5353 transport=udp"
				responders := ""
				if !winner {
					var noWinner dns.SummaryResponse
					event.Winner = noWinner
					selected = "none"
					responders = " responders=[192.0.2.10:5353/udp, [2001:db8::10]:5353/tcp]"
				}
				want := prefix + selected + suffix + responders
				wantOutput := ""
				if verbose {
					want += verboseFields + firstResponse + secondResponse
					wantOutput = "[FAIL] DNS: " + want + "\n"
				}
				var output bytes.Buffer
				report := NewTestReport(&output, verbose)
				report.DNSSummary(event)
				if len(report.rows) != 1 || report.rows[0] != (reportRow{reportStatusFailed, summaryStep, want}) ||
					output.String() != wantOutput {
					t.Fatalf("DNS rows=%+v output=%q, want detail=%q output=%q", report.rows, output.String(), want, wantOutput)
				}
			})
		}
	}
}

func TestDNSSummaryResponseCardinality(t *testing.T) {
	const prefix = "[OK] DNS: name=\"_ldap._tcp.corp.example.\" type=SRV duration=42.0ms " +
		"winner=192.0.2.10:5353 transport=udp servers_queried=3 outcome=answered purpose=discovery " +
		"lookup_id=10 question_id=11 operation=\"lookup_srv\" attempts=4"
	const response = " response={server=192.0.2.10:5353 peer=\"192.0.2.10:5353\" transport=udp rcode=RCodeSuccess}"
	for _, tc := range []struct {
		name   string
		count  int
		suffix string
	}{
		{"no detailed replies", 0, ""},
		{"one detailed reply", 1, response},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := dnsSummaryFixture()
			event.Responses = event.Responses[:tc.count]
			var output bytes.Buffer
			report := NewTestReport(&output, true)
			report.DNSSummary(event)
			if want := prefix + tc.suffix + "\n"; output.String() != want {
				t.Fatalf("DNS output=%q, want %q", output.String(), want)
			}
		})
	}
}

func TestCompactResultsTable(t *testing.T) {
	var output bytes.Buffer
	report := NewTestReport(&output, false)
	report.Line("INFO", "Message submission", "disabled; no email sent")
	report.Step("SMTP STARTTLS", nil, "verified certificate")
	report.Step("SMTP AUTH GSSAPI", errors.New("535 authentication rejected"), "")
	report.Line("WARN", "Skipped credential identity", "unusable identity")
	report.Step("SMTP greeting", nil, "verbose-only greeting")
	report.Operation(context.Background(), observe.Event{Operation: "credential_acquire", Outcome: observe.Success})
	report.DNSSummary(dnsSummaryFixture())
	if output.Len() != 0 {
		t.Fatal("compact results must be buffered until Finish")
	}
	original := errors.New("authentication failed")
	err := original
	report.Finish(&err)
	if !errors.Is(err, original) {
		t.Fatalf("lost original failure: %v", err)
	}
	rendered := output.String()
	for _, want := range []string{
		"╭", "╮", "╰", "╯", "CHECK", "RESULT / DETAILS",
		"Transport security", "[FAIL] SMTP AUTH GSSAPI", "535 authentication rejected",
		"[WARN] Skipped credential identity", "[FAIL] Test", "No email sent",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("missing %q:\n%s", want, rendered)
		}
	}
	for _, unwanted := range []string{"\x1b[", "verbose-only", "credential_acquire", "_ldap._tcp"} {
		if strings.Contains(rendered, unwanted) {
			t.Errorf("unexpected detail %q:\n%s", unwanted, rendered)
		}
	}
}

func TestReportTableColoursAreLocal(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var output bytes.Buffer
		report := NewTestReport(&output, false)
		report.color = enabled
		report.Step("SMTP STARTTLS", nil, "verified")
		report.Step("SMTP AUTH GSSAPI", errors.New("rejected"), "")
		var err error
		report.Finish(&err)
		for _, colour := range []string{"\x1b[32m", "\x1b[31m"} {
			if strings.Contains(output.String(), colour) != enabled {
				t.Fatalf("color=%v missing/unexpected %q:\n%s", enabled, colour, &output)
			}
		}
	}
}

func TestReportDoesNotColourNonTerminalWriters(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var output bytes.Buffer
	report := NewTestReport(&output, false)
	if report.color {
		t.Fatal("non-terminal writer must not enable colour")
	}
	report.Step("SMTP AUTH GSSAPI", nil, "accepted")
	var err error
	report.Finish(&err)
	if err != nil || strings.Contains(output.String(), "\x1b[") {
		t.Fatalf("unexpected error or ANSI escapes: %v\n%s", err, &output)
	}
}

func TestDNSReportVerbosity(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		t.Run(strconv.FormatBool(verbose), func(t *testing.T) {
			var output bytes.Buffer
			report := NewTestReport(&output, verbose)
			ctx := context.Background()
			report.Exchange(ctx, observe.ExchangeEvent{Protocol: "dns", Request: "TypeSRV", Outcome: observe.Success})
			report.Operation(ctx, observe.Event{Operation: "dns.lookup", Outcome: observe.Success})
			report.Operation(ctx, observe.Event{Operation: "addns.refresh", Outcome: observe.Success})
			report.DNSSummary(dnsSummaryFixture())
			report.Exchange(ctx, observe.ExchangeEvent{Protocol: "ldap", Outcome: observe.Success})
			report.Operation(ctx, observe.Event{Operation: "credential_acquire", Outcome: observe.Success})
			if !verbose {
				if output.Len() != 0 {
					t.Fatal("compact report emitted low-level events before completion")
				}
				var err error
				report.Finish(&err)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(output.String(), "protocol=") || strings.Contains(output.String(), "_ldap.") {
					t.Fatalf("compact report leaked DNS/SDK details:\n%s", &output)
				}
				return
			}
			text := output.String()
			want := "[OK] DNS: name=\"_ldap._tcp.corp.example.\" type=SRV duration=42.0ms " +
				"winner=192.0.2.10:5353 transport=udp servers_queried=3 outcome=answered purpose=discovery"
			if !strings.Contains(text, want) || strings.Count(text, "] DNS:") != 1 {
				t.Fatalf("missing or duplicate DNS summary:\n%s", text)
			}
			for _, detail := range []string{
				`protocol="dns"`, "AD SDK dns.lookup", "AD SDK addns.refresh",
				"lookup_id=10", "question_id=11", "attempts=4", `peer="192.0.2.10:5353"`,
			} {
				if strings.Contains(text, detail) != verbose {
					t.Errorf("verbose=%v detail=%q:\n%s", verbose, detail, text)
				}
			}
			for _, detail := range []string{`protocol="ldap"`, "AD SDK credential_acquire"} {
				if !strings.Contains(text, detail) {
					t.Errorf("non-DNS diagnostic hidden: %q", detail)
				}
			}
			var err error
			report.Finish(&err)
			if err != nil || !strings.Contains(output.String(), "2 AD exchanges observed") {
				t.Fatalf("hidden exchanges were not counted: %v\n%s", err, &output)
			}
		})
	}
}

func TestDNSSummaryOutcomesWithoutWinner(t *testing.T) {
	for _, test := range []struct {
		outcome dns.SummaryOutcome
		status  string
	}{
		{dns.SummaryNotFound, "INFO"},
		{dns.SummaryNoData, "INFO"},
		{dns.SummaryFailed, "FAIL"},
		{dns.SummaryCanceled, "FAIL"},
		{dns.SummaryDeadline, "FAIL"},
		{dns.SummaryOutcome("unrecognized-outcome"), "FAIL"},
	} {
		t.Run(string(test.outcome), func(t *testing.T) {
			event := dnsSummaryFixture()
			event.Outcome = test.outcome
			event.Winner = dns.SummaryResponse{}
			event.Responses = nil
			event.ServersQueried, event.Attempts = 0, 0
			var output bytes.Buffer
			NewTestReport(&output, true).DNSSummary(event)
			text := output.String()
			for _, want := range []string{
				"[" + test.status + "] DNS:", "winner=none", "servers_queried=0",
				"outcome=" + string(test.outcome), "duration=42.0ms",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("missing %q:\n%s", want, text)
				}
			}
			if strings.Contains(text, "192.0.2.") || strings.Contains(text, "transport=") {
				t.Fatalf("fabricated a winning endpoint:\n%s", text)
			}
		})
	}
}

func TestDNSSummaryConsensusAndIPv6(t *testing.T) {
	event := dnsSummaryFixture()
	event.Outcome = dns.SummaryNotFound
	event.Winner = dns.SummaryResponse{}
	event.Responses = []dns.SummaryResponse{
		{Server: netip.MustParseAddrPort("192.0.2.10:53"), Transport: "udp", RCode: dnsmessage.RCodeNameError},
		{Server: netip.MustParseAddrPort("[2001:db8::10]:5353"), Transport: "tcp", RCode: dnsmessage.RCodeNameError},
	}
	var output bytes.Buffer
	NewTestReport(&output, true).DNSSummary(event)
	if !strings.Contains(output.String(), "winner=none") ||
		!strings.Contains(output.String(), "responders=[192.0.2.10:53/udp, [2001:db8::10]:5353/tcp]") {
		t.Fatalf("consensus was misattributed:\n%s", &output)
	}
	event.Winner = event.Responses[1]
	output.Reset()
	NewTestReport(&output, true).DNSSummary(event)
	if !strings.Contains(output.String(), "winner=[2001:db8::10]:5353 transport=tcp") {
		t.Fatalf("IPv6/TCP endpoint was not preserved:\n%s", &output)
	}
}

func TestDNSSummariesAreConcurrentAndQuestionAttributed(t *testing.T) {
	var output bytes.Buffer
	report := NewTestReport(&output, true)
	var wg sync.WaitGroup
	for index := range 40 {
		wg.Go(func() {
			event := dnsSummaryFixture()
			event.Name = fmt.Sprintf("host%d.corp.example.", index)
			event.Duration = time.Duration(index+1) * time.Millisecond
			event.ServersQueried = index + 1
			report.DNSSummary(event)
		})
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 40 {
		t.Fatalf("got %d summary lines, want 40", len(lines))
	}
	for index := range 40 {
		want := fmt.Sprintf("[OK] DNS: name=\"host%d.corp.example.\" type=SRV duration=%s "+
			"winner=192.0.2.10:5353 transport=udp servers_queried=%d outcome=answered purpose=discovery",
			index, formatDuration(time.Duration(index+1)*time.Millisecond), index+1)
		if !strings.Contains(output.String(), want) {
			t.Errorf("missing intact summary %q", want)
		}
	}
}

type dnsReportFailureWriter struct{ err error }

func (w dnsReportFailureWriter) Write([]byte) (int, error) { return 0, w.err }

func TestDNSSummaryOutputFailureIsReturned(t *testing.T) {
	writeErr := errors.New("DNS summary output failed")
	report := NewTestReport(dnsReportFailureWriter{writeErr}, false)
	report.DNSSummary(dnsSummaryFixture())
	lookupErr := errors.New("lookup failed")
	err := lookupErr
	report.Finish(&err)
	if !errors.Is(err, writeErr) || !errors.Is(err, lookupErr) {
		t.Fatalf("lost report or lookup error: %v", err)
	}
}

func TestDNSDiagnosticOutputFailureIsReturned(t *testing.T) {
	writeErr := errors.New("DNS diagnostic output failed")
	report := NewTestReport(dnsReportFailureWriter{writeErr}, false)
	report.DNSDiagnostic(addns.DiagnosticResult{Skip: addns.DiagnosticDeadline})
	lookupErr := errors.New("original lookup failed")
	err := lookupErr
	report.Finish(&err)
	if !errors.Is(err, writeErr) || !errors.Is(err, lookupErr) {
		t.Fatalf("lost diagnostic output or original lookup error: %v", err)
	}
}

func TestDNSReportWithSDKQuery(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		t.Run(strconv.FormatBool(verbose), func(t *testing.T) {
			listener, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer closeMailTest(t, listener)
			if deadlineErr := listener.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
				t.Fatal(deadlineErr)
			}
			done := make(chan error, 1)
			go func() {
				buffer := make([]byte, 4096)
				n, peer, readErr := listener.ReadFrom(buffer)
				if readErr != nil {
					done <- readErr
					return
				}
				var query dnsmessage.Message
				if unpackErr := query.Unpack(buffer[:n]); unpackErr != nil {
					done <- unpackErr
					return
				}
				if len(query.Questions) != 1 {
					done <- fmt.Errorf("got %d questions, want 1", len(query.Questions))
					return
				}
				response := dnsmessage.Message{
					Header: dnsmessage.Header{
						ID: query.ID, Response: true,
						RecursionDesired: query.RecursionDesired, RecursionAvailable: true,
					},
					Questions: query.Questions,
					Answers: []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{
							Name: query.Questions[0].Name,
							Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60,
						},
						Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 20}},
					}},
				}
				wire, readErr := response.Pack()
				if readErr == nil {
					_, readErr = listener.WriteTo(wire, peer)
				}
				done <- readErr
			}()
			var output bytes.Buffer
			report := NewTestReport(&output, verbose)
			server := netip.MustParseAddrPort(listener.LocalAddr().String())
			client, err := dns.New(dns.Options{
				Servers: []netip.AddrPort{server}, Timeout: 3 * time.Second,
				Summary: report.DNSSummary, Hooks: observe.Hooks{Exchange: report.Exchange},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if err := client.Close(ctx); err != nil {
					t.Error(err)
				}
			}()
			if _, err := client.Query(context.Background(), "mailgw.corp.example", dnsmessage.TypeA); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			text := output.String()
			if !verbose {
				if text != "" {
					t.Fatalf("successful DNS details escaped compact report:\n%s", text)
				}
				return
			}
			for _, want := range []string{
				`[OK] DNS: name="mailgw.corp.example." type=A duration=`,
				"winner=" + server.String() + " transport=udp servers_queried=1 outcome=answered purpose=application",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("missing %q:\n%s", want, text)
				}
			}
			if strings.Count(text, "] DNS:") != 1 || strings.Contains(text, `protocol="dns"`) != verbose ||
				strings.Contains(text, "attempts=1") != verbose {
				t.Fatalf("incorrect SDK summary count/verbosity:\n%s", text)
			}
		})
	}
}

func TestNilReportAndRecoverIssuesBounds(t *testing.T) {
	var nilReport *TestReport
	nilReport.Operation(t.Context(), observe.Event{Operation: "ldap.search"})
	nilReport.Exchange(t.Context(), observe.ExchangeEvent{Protocol: "ldap"})
	nilReport.DNSSummary(dnsSummaryFixture())
	nilReport.DNSDiagnostic(addns.DiagnosticResult{Skip: addns.DiagnosticDeadline})
	nilReport.Trace(t.Context(), observe.TraceEvent{Phase: observe.TraceCompleted})
	nilReport.Measure("SMTP EHLO")()
	nilReport.Finish(nil)

	var output bytes.Buffer
	report := NewTestReport(&output, false)
	report.Line("WARN", "Step", "detail")
	report.RecoverIssues(-1, 1)
	report.RecoverIssues(2, 1)
	report.RecoverIssues(0, 5)
	if got := report.IssueCheckpoint(); got != 1 {
		t.Fatalf("out-of-bounds RecoverIssues mutated rows: got %d, want 1", got)
	}
	report.Finish(nil)
}

func TestSummaryTableAuthenticationAndCredentials(t *testing.T) {
	const missing = "Not reached / unavailable"
	const inapplicable = "Not applicable (certificate authentication; no Kerberos)"
	const user = "user@CORP.EXAMPLE"
	const spn = "smtp/relay.corp.example"
	for _, tt := range []struct {
		name, method, source, path, wantSource string
		kerberos                               bool
	}{
		{
			name: "cache path", method: "GSSAPI", source: "ccache", path: "/tmp/cache",
			wantSource: "ccache (/tmp/cache)", kerberos: true,
		},
		{
			name: "uppercase cache", method: "GSSAPI", source: "CCACHE", path: "/tmp/cache",
			wantSource: "CCACHE (/tmp/cache)", kerberos: true,
		},
		{
			name: "mixed-case method and keytab", method: "gSsApI", source: "KeYtAb", path: "/tmp/key tab",
			wantSource: "KeYtAb (/tmp/key tab)", kerberos: true,
		},
		{name: "cache without path", method: "GSSAPI", source: "ccache", wantSource: "ccache", kerberos: true},
		{name: "keytab without path", method: "GSSAPI", source: "keytab", wantSource: "keytab", kerberos: true},
		{
			name: "password ignores path", method: "GSSAPI", source: "password", path: "/tmp/unused",
			wantSource: "password", kerberos: true,
		},
		{
			name: "sspi ignores path", method: "GSSAPI", source: "sspi", path: "/tmp/unused",
			wantSource: "sspi", kerberos: true,
		},
		{name: "missing source", method: "GSSAPI", path: "/tmp/unused", wantSource: missing, kerberos: true},
		{
			name: "certificate hides stale credentials", method: "mTLS", source: "ccache", path: "/tmp/cache",
			wantSource: inapplicable,
		},
		{name: "empty method", source: "keytab", path: "/tmp/keytab", wantSource: inapplicable},
		{
			name: "unknown method", method: "future-method", source: "keytab", path: "/tmp/keytab",
			wantSource: inapplicable,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := NewTestReport(&bytes.Buffer{}, false)
			report.started, report.snapshotAt = fixtureEpoch, fixtureEpoch.Add(20*time.Second)
			report.Value("Hostname", "worker.corp.example")
			report.Value(reportAuthMethod, tt.method)
			report.Value(reportUser, user)
			report.Value(reportSPN, spn)
			report.Value(reportCredentialSource, tt.source)
			report.Value("Cred source path", tt.path)
			before := maps.Clone(report.values)
			wantUser, wantSPN := inapplicable, inapplicable
			if tt.kerberos {
				wantUser, wantSPN = user, spn
			}
			wantMethod := tt.method
			if wantMethod == "" {
				wantMethod = missing
			}
			want := [][2]string{
				{"Hostname", "worker.corp.example"},
				{"Target relay", missing},
				{"AD domain", missing},
				{reportUser, wantUser},
				{"Mail (from)", missing},
				{reportCredentialSource, tt.wantSource},
				{reportAuthMethod, wantMethod},
				{reportSPN, wantSPN},
				{"Transport security", missing},
				{"Authentication", missing},
				{"Total runtime", "20.0s"},
			}
			rows := report.summaryTable().rows
			if len(rows) != len(want) {
				t.Fatalf("summary has %d rows, want %d: %v", len(rows), len(want), rows)
			}
			for i, expected := range want {
				if len(rows[i]) != 2 || rows[i][0] != expected[0] || rows[i][1] != expected[1] {
					t.Errorf("summary row %d = %v, want %v", i, rows[i], expected)
				}
			}
			if !maps.Equal(report.values, before) {
				t.Fatal("summary formatting mutated raw report values")
			}
		})
	}
}

func TestSummaryTableRuntimeBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name, total, execution string
		elapsed, prompt        time.Duration
		prompted               bool
	}{
		{name: "unprompted ignores stored interval", elapsed: 20 * time.Second, prompt: 12 * time.Second, total: "20.0s"},
		{
			name: "prompt subtracted", elapsed: 20 * time.Second, prompt: 12 * time.Second,
			prompted: true, total: "20.0s", execution: "8.0s",
		},
		{
			name: "prompt equals elapsed", elapsed: time.Second, prompt: time.Second,
			prompted: true, total: "1.0s", execution: "0.0ms",
		},
		{
			name: "prompt exceeds elapsed", elapsed: time.Second, prompt: 2 * time.Second,
			prompted: true, total: "1.0s", execution: "0.0ms",
		},
		{name: "zero elapsed", prompted: true, total: "0.0ms", execution: "0.0ms"},
		{name: "snapshot before start", elapsed: -time.Second, prompted: true, total: "-1.0s", execution: "0.0ms"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := NewTestReport(&bytes.Buffer{}, false)
			report.started, report.snapshotAt = fixtureEpoch, fixtureEpoch.Add(tt.elapsed)
			report.passwordPrompted, report.promptDuration = tt.prompted, tt.prompt
			report.Value("Total runtime", "stored total")
			report.Value("Execution runtime", "stored execution")
			before := maps.Clone(report.values)
			want := [][2]string{{"Total runtime", tt.total}}
			count := 11
			if tt.prompted {
				want = append(want, [2]string{"Execution runtime", tt.execution})
				count++
			}
			rows := report.summaryTable().rows
			if len(rows) != count {
				t.Fatalf("summary has %d rows, want %d: %v", len(rows), count, rows)
			}
			for i, row := range rows[len(rows)-len(want):] {
				if len(row) != 2 || row[0] != want[i][0] || row[1] != want[i][1] {
					t.Errorf("runtime row %d = %v, want %v", i, row, want[i])
				}
			}
			if !maps.Equal(report.values, before) {
				t.Fatal("runtime formatting mutated raw report values")
			}
		})
	}
}
