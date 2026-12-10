package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	netmail "net/mail"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestJSONReportTableBoundaries(t *testing.T) {
	tests := []struct {
		name         string
		source       reportTable
		columns      []string
		rows         [][]string
		wireFragment string
	}{
		{
			name: "nil header and rows", source: reportTable{},
			columns: []string{"Key", "Value"}, rows: [][]string{},
		},
		{
			name: "explicit empty rows", source: reportTable{rows: []table.Row{}},
			columns: []string{"Key", "Value"}, rows: [][]string{},
		},
		{
			name: "explicit empty header", source: reportTable{header: table.Row{}},
			columns: []string{}, rows: [][]string{},
		},
		{
			name: "header without rows", source: reportTable{header: table.Row{"Property", "Result"}},
			columns: []string{"Property", "Result"}, rows: [][]string{},
		},
		{
			name: "nil and empty row cells",
			source: reportTable{header: table.Row{"value"}, rows: []table.Row{
				nil, {},
			}},
			columns: []string{"value"}, rows: [][]string{{}, {}},
		},
		{
			name: "ragged rows retain widths",
			source: reportTable{header: table.Row{"first", "second"}, rows: []table.Row{
				{"one"}, {"two", "three", "extra"}, {},
			}},
			columns: []string{"first", "second"}, rows: [][]string{{"one"}, {"two", "three", "extra"}, {}},
		},
		{
			name: "mixed header types",
			source: reportTable{header: table.Row{
				"label", int64(17), true, nil, time.Second, netip.MustParseAddr("192.0.2.1"),
			}},
			columns: []string{"label", "17", "true", "<nil>", "1s", "192.0.2.1"}, rows: [][]string{},
		},
		{
			name: "mixed cell types",
			source: reportTable{header: table.Row{"values"}, rows: []table.Row{
				{nil, true, 17, 1.25, time.Second, []int{1, 2}},
			}},
			columns: []string{"values"}, rows: [][]string{{"<nil>", "true", "17", "1.25", "1s", "[1 2]"}},
		},
		{
			name: "raw unicode and escaped text",
			source: reportTable{header: table.Row{"<&>\"header"}, rows: []table.Row{
				{"<script>&\"'\n\tJörg@corp.example", "FILE:/tmp/user<&>.ccache"},
			}},
			columns:      []string{"<&>\"header"},
			rows:         [][]string{{"<script>&\"'\n\tJörg@corp.example", "FILE:/tmp/user<&>.ccache"}},
			wireFragment: `\u003cscript\u003e\u0026\"'\n\tJörg@corp.example`,
		},
		{
			name: "invalid utf8 follows json normalization",
			source: reportTable{header: table.Row{string([]byte{0xff})}, rows: []table.Row{
				{string([]byte{'a', 0xff, 'b'})},
			}},
			columns: []string{"\ufffd"}, rows: [][]string{{"a\ufffdb"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := NewTestReport(io.Discard, false)
			report.snapshotAt = fixtureEpoch
			data, err := report.jsonSnapshotTables(reportTables{summary: tt.source})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(data, []byte("{\n  \"schema_version\": 2,\n")) || !bytes.HasSuffix(data, []byte("}\n")) {
				t.Fatalf("JSON indentation, schema prefix or final newline changed:\n%s", data)
			}
			var snapshot jsonTestReport
			if err := json.Unmarshal(data, &snapshot); err != nil {
				t.Fatal(err)
			}
			want := []jsonReportTable{{ID: "summary", Title: "Summary", Columns: tt.columns, Rows: tt.rows}}
			if !reflect.DeepEqual(snapshot.Tables, want) {
				t.Fatalf("JSON table conversion: got %#v, want %#v", snapshot.Tables, want)
			}
			if tt.wireFragment != "" && !bytes.Contains(data, []byte(tt.wireFragment)) {
				t.Fatalf("JSON cell encoding lost %q:\n%s", tt.wireFragment, data)
			}
		})
	}
}

type jsonReportCell struct {
	value string
	calls *[]string
}

func (c jsonReportCell) String() string {
	*c.calls = append(*c.calls, c.value)
	return c.value
}

func TestJSONReportTableStringificationOrder(t *testing.T) {
	calls := []string{}
	cell := func(value string) jsonReportCell {
		return jsonReportCell{value: value, calls: &calls}
	}
	source := reportTable{
		header: table.Row{cell("first header"), cell("second header")},
		rows: []table.Row{
			{cell("first row first cell"), cell("first row second cell")},
			{cell("second row first cell"), cell("second row second cell")},
		},
	}
	report := NewTestReport(io.Discard, false)
	if _, err := report.jsonSnapshotTables(reportTables{summary: source}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"first header", "second header",
		"first row first cell", "first row second cell",
		"second row first cell", "second row second cell",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("cell stringification order/count: got %v, want %v", calls, want)
	}
}

func TestJSONSnapshotEncodingFailure(t *testing.T) {
	report := NewTestReport(io.Discard, false)
	report.snapshotAt = time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC)
	data, err := report.jsonSnapshotTables(reportTables{})
	if err == nil || data != nil {
		t.Fatalf("unencodable snapshot: got data=%q, err=%v; want nil data and encoding error", data, err)
	}
	var marshalError *json.MarshalerError
	if !errors.As(err, &marshalError) {
		t.Fatalf("encoding error lost its time marshaler cause or report context: %v", err)
	}
	isTimeType := marshalError.Type == reflect.TypeFor[time.Time]() || marshalError.Type == reflect.TypeFor[*time.Time]()
	if !isTimeType || !strings.HasPrefix(err.Error(), "encode testmail JSON report: ") {
		t.Fatalf("encoding error lost its time marshaler cause or report context: %v", err)
	}
}

func TestTestmailJSONTablesSnapshot(t *testing.T) {
	for _, mode := range []struct {
		name           string
		debug, verbose bool
	}{
		{"normal", false, false},
		{"verbose", false, true},
		{"debug", true, false},
		{"debug-verbose", true, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			report := NewTestReport(io.Discard, mode.verbose)
			report.started = time.Now().Add(-2 * time.Second)
			if mode.debug {
				report.EnableDebug()
			}
			user := `Jörg <&> "user"@corp.example`
			path := `/tmp/Jörg<&>.ccache`
			report.Value("User", user)
			report.Value("Cred source", "ccache")
			report.Value("Cred source path", path)
			report.Value("Authentication", "OK")
			report.passwordPrompted = true
			report.promptDuration = time.Second
			report.Value("Unreported internal value", "must-not-be-attached")
			report.Line("WARN", "Synthetic check", user)
			report.TLS(strongTLSState())
			report.KerberosTicket(testTicketMetadata(time.Now()))
			report.Inventory(discovery.InventoryEvent{Advertised: []discovery.Endpoint{
				{FQDN: "dc.corp.example", Port: 389, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}},
			}})
			report.Trace(context.Background(), observe.TraceEvent{
				Kind: observe.ExchangeTrace, Phase: observe.TraceCompleted, Protocol: "ldap",
				Server: "192.0.2.10:389", Response: true, Outcome: observe.Success, Duration: 20 * time.Millisecond,
			})
			traceCount := len(report.traces)
			before := time.Now()
			data, err := report.TestMessage("self@corp.example", []string{"recipient@corp.example"})
			after := time.Now()
			if err != nil {
				t.Fatal(err)
			}
			message, err := netmail.ReadMessage(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			bodies, jsonData := testmailContents(t, message)
			var snapshot jsonTestReport
			if err := json.Unmarshal(jsonData, &snapshot); err != nil {
				t.Fatal(err)
			}
			if snapshot.SchemaVersion != 2 || snapshot.SnapshotPhase != "after_transport_authentication_before_data" ||
				snapshot.SnapshotAt.Before(before) || snapshot.SnapshotAt.After(after) {
				t.Fatalf("incorrect snapshot metadata: %+v", snapshot)
			}
			wantIDs := []string{"summary", "issues"}
			if mode.debug {
				wantIDs = append(wantIDs, "runtime", "dc_observations")
				if mode.verbose {
					wantIDs = append(wantIDs, "step_timings")
				}
				wantIDs = append(wantIDs, "tls", "authentication", "crypto", "validity")
			}
			var ids []string
			for _, item := range snapshot.Tables {
				ids = append(ids, item.ID)
				if item.Title == "" || len(item.Columns) == 0 {
					t.Fatalf("table lacks title or columns: %+v", item)
				}
				for _, row := range item.Rows {
					if len(row) != len(item.Columns) {
						t.Fatalf("row does not match columns: %+v", item)
					}
				}
				switch item.ID {
				case "summary":
					if len(item.Rows) < 2 || item.Rows[len(item.Rows)-2][0] != "Total runtime" ||
						item.Rows[len(item.Rows)-1][0] != "Execution runtime" {
						t.Fatalf("JSON summary lost the prompted execution runtime or its order: %v", item.Rows)
					}
					for _, row := range item.Rows {
						if !strings.Contains(bodies["text/plain"], row[0]+": "+row[1]) {
							t.Errorf("attachment summary differs from plain text: %v", row)
						}
						if row[0] == "User" && row[1] != user {
							t.Errorf("raw Unicode/user value not preserved: %v", row)
						}
						if row[0] == "Cred source" && row[1] != "ccache ("+path+")" {
							t.Errorf("credential path not preserved: %v", row)
						}
						if row[0] == "Total runtime" && row[1] != formatDuration(snapshot.SnapshotAt.Sub(report.started)) {
							t.Errorf("runtime does not use snapshot time: %v", row)
						}
						if row[0] == "Execution runtime" && row[1] != formatDuration(snapshot.SnapshotAt.Sub(report.started)-report.promptDuration) {
							t.Errorf("execution runtime did not exclude prompting in the JSON snapshot: %v", row)
						}
					}
				case "issues":
					if !reflect.DeepEqual(item.Rows, [][]string{{"[WARN] Synthetic check", user}}) {
						t.Errorf("incorrect issue content: %v", item.Rows)
					}
				case "runtime":
					for _, row := range item.Rows {
						if !strings.Contains(bodies["text/plain"], row[0]+": "+row[1]) {
							t.Errorf("attachment runtime differs from plain text: %v", row)
						}
					}
				case "dc_observations":
					want := [][]string{{"dc.corp.example:389", "ldap", "Responded", "20.0ms", "1"}}
					if !reflect.DeepEqual(item.Rows, want) {
						t.Errorf("incorrect DC content: got %v, want %v", item.Rows, want)
					}
				case "step_timings":
					if len(item.Rows) != traceCount {
						t.Errorf("step timings not captured before report generation: got %d, want %d", len(item.Rows), traceCount)
					}
				case "tls":
					for i, row := range report.tlsDetails {
						for j, cell := range row {
							if item.Rows[i][j] != cell {
								t.Errorf("TLS cell differs from source: %v", item.Rows[i])
							}
						}
					}
				case "crypto":
					for i, row := range report.cryptoTable().rows {
						for j, cell := range row {
							if item.Rows[i][j] != cell {
								t.Errorf("crypto cell differs from source: %v", item.Rows[i])
							}
						}
					}
				case "validity":
					snapshotReport := &TestReport{snapshotAt: snapshot.SnapshotAt, tlsValidity: report.tlsValidity, ticketMetadata: report.ticketMetadata}
					for i, row := range snapshotReport.validityTable().rows {
						for j, cell := range row {
							if item.Rows[i][j] != cell {
								t.Errorf("validity cell differs from source: %v", item.Rows[i])
							}
						}
					}
				}
			}
			if !reflect.DeepEqual(ids, wantIDs) {
				t.Errorf("table selection/order: got %v, want %v", ids, wantIDs)
			}
			if bytes.Contains(jsonData, []byte("must-not-be-attached")) || bytes.Contains(jsonData, []byte{0x1b}) {
				t.Fatal("unreported data or terminal styling leaked into JSON")
			}
		})
	}
}

func TestTestmailOmitsDCRowsWithoutResponseLatency(t *testing.T) {
	report := NewTestReport(io.Discard, false)
	report.EnableDebug()
	report.Inventory(discovery.InventoryEvent{Advertised: []discovery.Endpoint{
		{FQDN: "connected.corp.example", Port: 389},
		{FQDN: "failed.corp.example", Port: 389},
	}})
	for _, event := range []observe.TraceEvent{
		{Kind: observe.ConnectionTrace, Protocol: "ldap", Server: "connected.corp.example:389", Outcome: observe.Success},
		{Kind: observe.ExchangeTrace, Protocol: "ldap", Server: "failed.corp.example:389", Outcome: observe.Failed},
	} {
		event.Phase, event.Duration = observe.TraceCompleted, time.Millisecond
		report.Trace(t.Context(), event)
	}
	data, err := report.TestMessage("self@corp.example", []string{"self@corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	message, err := netmail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	bodies, jsonData := testmailContents(t, message)
	var snapshot jsonTestReport
	if err := json.Unmarshal(jsonData, &snapshot); err != nil {
		t.Fatal(err)
	}
	for _, item := range snapshot.Tables {
		if item.ID == "dc_observations" {
			t.Fatalf("JSON contains DC rows without latency: %+v", item)
		}
	}
	if !strings.Contains(string(jsonData), noDCResponseLatencies) {
		t.Fatal("JSON omitted the no-latency explanation")
	}
	for format, body := range bodies {
		if strings.Contains(body, "connected.corp.example") || strings.Contains(body, "failed.corp.example") ||
			!strings.Contains(body, noDCResponseLatencies) {
			t.Fatalf("%s did not apply latency-only filtering:\n%s", format, body)
		}
	}
}

func TestTestmailJSONMinimalReport(t *testing.T) {
	report := NewTestReport(io.Discard, false)
	data, err := report.TestMessage("self@corp.example", []string{"self@corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	message, err := netmail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	_, jsonData := testmailContents(t, message)
	var snapshot jsonTestReport
	if err := json.Unmarshal(jsonData, &snapshot); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Tables) != 1 || snapshot.Tables[0].ID != "summary" {
		t.Fatalf("minimal testmail must always attach its summary: %+v", snapshot.Tables)
	}
}
