package report

import (
	htmlpkg "html"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/tblx"
	"github.com/otuschhoff/tblx/cli"
)

const (
	tableFixtureLabel = "label"
	tableFixtureValue = "value"
)

func renderTestTerminalCell(cell tblx.Cell, color bool) string {
	rendered := cli.Render(tblx.Table{
		Columns: []tblx.Column{{}},
		Rows:    []tblx.Row{{cell}},
		CLI:     tblx.CLITableHints{HideHeader: true},
	}, cli.Options{Style: tblx.StyleRounded, Color: color})
	lines := strings.Split(rendered, "\n")
	if len(lines) < 3 {
		return ""
	}
	row := lines[1]
	row = strings.TrimPrefix(row, tblx.Grey("│"))
	row = strings.TrimPrefix(row, "│")
	row = strings.TrimSuffix(row, tblx.Grey("│"))
	row = strings.TrimSuffix(row, "│")
	return strings.TrimSuffix(strings.TrimPrefix(row, " "), " ")
}

func (f *reportFormatter) renderTestCell(value, key string) string {
	switch f.format {
	case reportPlain:
		return value
	case reportTerminal:
		return renderTestTerminalCell(f.describeReportCell(value, key), f.color)
	case reportHTML:
		return f.formatMarkupCell(value, key)
	default:
		return f.formatMarkupCell(value, key)
	}
}

func formatReportCell(value, key string, format reportFormat, color bool, domain string) string {
	formatter := reportFormatter{format: format, color: color, domain: domain}
	return formatter.renderTestCell(value, key)
}

func formatDomain(value string, format reportFormat, color bool, domain string) string {
	formatter := reportFormatter{format: format, color: color, domain: domain}
	switch format {
	case reportPlain:
		return value
	case reportTerminal:
		return renderTestTerminalCell(formatter.domainCell(value, tblx.ToneDefault), color)
	case reportHTML:
		return renderHTMLCell(formatter.domainCell(value, tblx.ToneDefault))
	default:
		return value
	}
}

func TestReportColumnInitializationPreservesStyles(t *testing.T) {
	expected := reportColumnConfig{number: 2, widthMax: 76}
	if got := reportColumn(2, 76); !reflect.DeepEqual(got, expected) {
		t.Fatalf("default column changed: %#v", got)
	}
	wrapped := softWrappedReportColumn(2, 76)
	if !wrapped.softWrap {
		t.Fatal("soft wrapping is missing")
	}
	var col tblx.Column
	applyColumnConfig(&col, wrapped)
	if !col.CLI.SoftWrap || col.CLI.WidthMax != 76 {
		t.Fatalf("CLIColumnHints soft wrap not propagated: %#v", col.CLI)
	}
	wrapped.softWrap = false
	if !reflect.DeepEqual(wrapped, expected) {
		t.Fatalf("soft wrapping changed unrelated defaults: %#v", wrapped)
	}
	expected = reportColumnConfig{number: 2, align: tblx.AlignRight, alignHeader: tblx.AlignRight}
	if got := rightAlignedReportColumn(2); !reflect.DeepEqual(got, expected) {
		t.Fatalf("right alignment changed unrelated defaults: %#v", got)
	}
}

func TestReportFormatterDomainReuse(t *testing.T) {
	for _, domain := range []string{"", "corp.example", "corp[1].example"} {
		for _, mode := range domainBenchmarkFormats {
			formatter := reportFormatter{format: mode.format, color: mode.color, domain: domain}
			formatter.renderTestCell("host."+domain, "Hostname")
			pattern := formatter.domainPattern
			wantPattern := domain != "" && mode.format != reportPlain
			if (pattern != nil) != wantPattern {
				t.Fatalf("domain=%q mode=%s compiled=%t, want %t", domain, mode.name, pattern != nil, wantPattern)
			}
			for _, value := range []string{
				"dc.corp.example:389; user@CORP.EXAMPLE",
				"relay.corp.example.attacker.test; node.corp.example-other.test",
				"host.corp[1].example; CN=<smtp>; <offline & synthetic>",
				"OK (CN=<smtp>; TLS1.3)",
				"-", "",
			} {
				for _, key := range []string{"Hostname", "Authentication", "", "Step"} {
					got := formatter.renderTestCell(value, key)
					if expected := formatReportCell(value, key, mode.format, mode.color, domain); got != expected {
						t.Fatalf("domain=%q mode=%s key=%s: %q, want %q", domain, mode.name, key, got, expected)
					}
					if formatter.domainPattern != pattern {
						t.Fatal("cell formatting replaced its render-local domain matcher")
					}
				}
			}
		}
	}
}

func TestEmptyReportTableDoesNotCompileDomain(_ *testing.T) {
	for _, format := range []reportFormat{reportPlain, reportTerminal, reportHTML} {
		reportTable{}.render(format, true, string([]byte{0xff}))
	}
}

func TestReportTableRenderPlainShortAndWideRows(t *testing.T) {
	noHeader := reportTable{rows: []tblx.Row{{}, {"only-one"}, {"k", "v"}}}
	if got := noHeader.renderPlain(); got != "only-one\nk: v" {
		t.Fatalf("unexpected no-header plain output: %q", got)
	}
	withHeader := reportTable{
		header: tblx.Row{"Col1"},
		rows:   []tblx.Row{{"v1", "extra"}},
	}
	if got := withHeader.renderPlain(); got != "Col1: v1\nextra" {
		t.Fatalf("unexpected wide-row plain output: %q", got)
	}
}

func TestReportTableIgnoresMissingNamedColumn(t *testing.T) {
	var report reportTable
	report.header = tblx.Row{"Label", "Content"}
	report.rows = []tblx.Row{{"ordinary", tableFixtureValue}}
	missing := reportColumnConfig{name: "not a column", align: tblx.AlignRight}
	for _, mode := range []struct {
		name   string
		format reportFormat
	}{
		{name: "terminal", format: reportTerminal},
		{name: "plain", format: reportPlain},
		{name: "html", format: reportHTML},
		{name: "unknown", format: reportFormat(99)},
	} {
		t.Run(mode.name, func(t *testing.T) {
			report.configs = nil
			want := report.render(mode.format, false, "")
			report.configs = []reportColumnConfig{missing}
			if got := report.render(mode.format, false, ""); got != want {
				t.Fatalf("missing column changed rendering: %q, want %q", got, want)
			}
		})
	}
}

func TestReportTableUnknownFormatRetainsUnwrappedRows(t *testing.T) {
	var report reportTable
	report.rows = []tblx.Row{{tableFixtureLabel, tableFixtureValue}}
	want := `<tr><th scope="row" style="text-align:left;vertical-align:top;padding:8px;` +
		`border:1px solid #d1d5db;white-space:pre-wrap">label</th>` +
		`<td style="text-align:left;vertical-align:top;padding:8px;` +
		`border:1px solid #d1d5db;white-space:pre-wrap">value</td></tr>`
	if got := report.render(reportFormat(99), false, ""); got != want {
		t.Fatalf("unknown format changed: %q, want %q", got, want)
	}
}

func TestReportTableBorderStyles(t *testing.T) {
	report := reportTable{header: tblx.Row{"Key", "Value"}, rows: []tblx.Row{
		{"Authentication", "OK"}, {"Hostname", "worker.corp.example"},
	}}
	for _, enabled := range []bool{false, true} {
		result := report.render(reportTerminal, enabled, "corp.example")
		for _, want := range []string{"\x1b[90m╭", "\x1b[90m│", "\x1b[90m├", "\x1b[90m╰"} {
			if strings.Contains(result, want) != enabled {
				t.Errorf("color=%t border style %q:\n%q", enabled, want, result)
			}
		}
		if !enabled && strings.Contains(result, "\x1b") {
			t.Fatalf("uncoloured table contains ANSI escapes: %q", result)
		}
	}
}

func TestReportCellStylePrecedence(t *testing.T) {
	const failed = "#b91c1c"
	const warning = "#a16207"
	const success = "#15803d"
	const info = "#0891b2"
	const muted = "#6b7280"
	for _, tt := range []struct {
		name, key, value, shade string
		ansi                    string
		bold, monospace         bool
	}{
		{
			name: "failure before warning and success", key: "Authentication", value: "OK FAILED WARNING: verified",
			shade: failed, ansi: tblx.ANSIRed,
		},
		{
			name: "failure escaping", key: "Transport security", value: "FAILED: <rejected&>",
			shade: failed, ansi: tblx.ANSIRed,
		},
		{
			name: "unconfirmed before OK", key: "Authentication", value: "OK (not confirmed)",
			shade: warning, ansi: tblx.ANSIYellow,
		},
		{
			name: "warning before verified", key: "Transport security", value: "WARNING: verified",
			shade: warning, ansi: tblx.ANSIYellow,
		},
		{
			name: "independent confirmation", key: "Authentication", value: "verified; not independently confirmed",
			shade: warning, ansi: tblx.ANSIYellow,
		},
		{
			name: "presentation before OK", key: "Authentication", value: "OK (not presented)",
			shade: warning, ansi: tblx.ANSIYellow,
		},
		{name: "verified without bold", key: "Transport security", value: "verified", shade: success, ansi: tblx.ANSIGreen},
		{name: "bold OK", key: "Authentication", value: "OK", shade: success, ansi: tblx.ANSIGreen, bold: true},
		{name: "OK prefix retained", key: "Transport security", value: "OKAY", shade: success, ansi: tblx.ANSIGreen, bold: true},
		{name: "unknown authentication", key: "Authentication", value: "pending", shade: info, ansi: tblx.ANSICyan},
		{
			name: "failure match remains case-sensitive", key: "Authentication", value: "failed: rejected",
			shade: info, ansi: tblx.ANSICyan,
		},
		{
			name: "verification match remains case-sensitive", key: "Authentication", value: "VERIFIED",
			shade: info, ansi: tblx.ANSICyan,
		},
		{
			name: "authentication before failure prefix", key: "Authentication", value: "[FAIL] rejected",
			shade: info, ansi: tblx.ANSICyan,
		},
		{
			name: "authentication before warning prefix", key: "Authentication", value: "[WARN] check",
			shade: info, ansi: tblx.ANSICyan,
		},
		{
			name: "password warning", key: reportCredentialSource, value: "password",
			shade: warning, ansi: tblx.ANSIYellow, monospace: true,
		},
		{
			name: "password match is case-insensitive", key: reportCredentialSource, value: "PaSsWoRd",
			shade: warning, ansi: tblx.ANSIYellow, monospace: true,
		},
		{name: "new age", key: "Age", value: "new", shade: muted, ansi: tblx.ANSIGrey},
		{name: "age remains case-sensitive", key: "Age", value: "NEW"},
		{name: "failure prefix", key: reportProperty, value: "[FAIL] rejected", shade: failed, ansi: tblx.ANSIRed},
		{name: "warning prefix", key: reportProperty, value: "[WARN] check", shade: warning, ansi: tblx.ANSIYellow},
		{name: "skip prefix", key: reportProperty, value: "[SKIP] check", shade: warning, ansi: tblx.ANSIYellow},
		{name: "info prefix", key: reportProperty, value: "[INFO] note", shade: info, ansi: tblx.ANSICyan},
		{name: "ordinary value", key: reportProperty, value: "ordinary"},
		{name: "unrecognized status", key: reportProperty, value: "[OK] accepted"},
		{
			name: "deferred technical wrapping", key: "Subject", value: "[FAIL] rejected",
			shade: failed, ansi: tblx.ANSIRed, monospace: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			htmlValue, ansiValue := htmlpkg.EscapeString(tt.value), tt.value
			if tt.shade != "" {
				htmlValue = `<span style="color:` + tt.shade + `">` + htmlValue + "</span>"
				ansiValue = tt.ansi + tt.value + tblx.ANSIReset
			}
			if tt.bold {
				htmlValue = `<strong style="color:` + tt.shade + `">OK</strong>` +
					htmlpkg.EscapeString(strings.TrimPrefix(tt.value, "OK"))
				ansiValue = tblx.ANSIBold + tt.ansi + "OK" + tblx.ANSIReset +
					strings.TrimPrefix(tt.value, "OK")
			}
			if tt.monospace {
				htmlValue = htmlMonospace(htmlValue)
			}
			for _, mode := range []struct {
				name, want string
				format     reportFormat
				color      bool
			}{
				{name: "plain", format: reportPlain, want: tt.value},
				{name: "plain-color", format: reportPlain, color: true, want: tt.value},
				{name: "terminal", format: reportTerminal, want: tt.value},
				{name: "terminal-color", format: reportTerminal, color: true, want: ansiValue},
				{name: "html", format: reportHTML, want: htmlValue},
				{name: "html-color", format: reportHTML, color: true, want: htmlValue},
				{name: "unknown", format: reportFormat(99), want: tt.value},
				{name: "unknown-color", format: reportFormat(99), color: true, want: tt.value},
			} {
				t.Run(mode.name, func(t *testing.T) {
					if got := formatReportCell(tt.value, tt.key, mode.format, mode.color, ""); got != mode.want {
						t.Fatalf("formatted cell = %q, want %q", got, mode.want)
					}
				})
			}
		})
	}
}

func TestReportSpecialCellBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name, key, value, html, ansi string
	}{
		{
			name: "short date", key: currentDayDateKey, value: "2034-01",
			html: htmlMonospace("2034-01"), ansi: "2034-01",
		},
		{
			name: "exact date length", key: currentDayDateKey, value: "2034-01-05",
			html: htmlMonospace(`<span style="color:#6b7280">2034-01-05</span>`), ansi: "\x1b[90m2034-01-05\x1b[0m",
		},
		{
			name: "escaped date suffix", key: currentYearDateKey, value: "2034-01-05<&>",
			html: htmlMonospace(`<span style="color:#6b7280">2034-</span>01-05&lt;&amp;&gt;`),
			ansi: "\x1b[90m2034-\x1b[0m01-05<&>",
		},
		{
			name: "cache path escaping", key: reportCredentialSource, value: "CCACHE (/tmp/a<&>)",
			html: htmlMonospace(`CCACHE <span style="color:#6b7280">(/tmp/a&lt;&amp;&gt;)</span>`),
			ansi: "CCACHE \x1b[90m(/tmp/a<&>)\x1b[0m",
		},
		{
			name: "unterminated cache path", key: reportCredentialSource, value: "ccache (/tmp/open",
			html: htmlMonospace("ccache (/tmp/open"), ansi: "ccache (/tmp/open",
		},
		{
			name: "other source path", key: reportCredentialSource, value: "other (/tmp/path)",
			html: htmlMonospace("other (/tmp/path)"), ansi: "other (/tmp/path)",
		},
		{
			name: "password path is not a password value", key: reportCredentialSource, value: "password (/tmp/path)",
			html: htmlMonospace("password (/tmp/path)"), ansi: "password (/tmp/path)",
		},
		{
			name: "empty cache path", key: reportCredentialSource, value: "ccache ()",
			html: htmlMonospace(`ccache <span style="color:#6b7280">()</span>`), ansi: "ccache \x1b[90m()\x1b[0m",
		},
		{
			name: "path under another key", key: "Check", value: "ccache (/tmp/path)",
			html: "ccache (/tmp/path)", ansi: "ccache (/tmp/path)",
		},
		{
			name: "placeholder before authentication color", key: "Authentication", value: "-",
			html: `<span style="color:#6b7280">-</span>`, ansi: "\x1b[90m-\x1b[0m",
		},
		{
			name: "placeholder is not technical", key: reportCredentialSource, value: "-",
			html: `<span style="color:#6b7280">-</span>`, ansi: "\x1b[90m-\x1b[0m",
		},
		{name: "empty date", key: currentDayDateKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, mode := range []struct {
				name, want string
				format     reportFormat
				color      bool
			}{
				{name: "plain", format: reportPlain, color: true, want: tt.value},
				{name: "terminal", format: reportTerminal, want: tt.value},
				{name: "terminal-color", format: reportTerminal, color: true, want: tt.ansi},
				{name: "html", format: reportHTML, want: tt.html},
				{name: "unknown", format: reportFormat(99), want: tt.value},
			} {
				t.Run(mode.name, func(t *testing.T) {
					if got := formatReportCell(tt.value, tt.key, mode.format, mode.color, ""); got != mode.want {
						t.Fatalf("formatted special cell = %q, want %q", got, mode.want)
					}
				})
			}
		})
	}
}

func TestReportCellStyles(t *testing.T) {
	for _, tc := range []struct {
		key, value, want string
	}{
		{"Authentication", "OK", `<strong style="color:#15803d">OK</strong>`},
		{"Transport security", "FAILED: rejected", `<span style="color:#b91c1c">FAILED: rejected</span>`},
		{"Transport security", "TLS off", `<span style="color:#0891b2">TLS off</span>`},
		{"User", `a<&@CORP.EXAMPLE`, htmlMonospace(`a&lt;&amp;<span style="color:#6b7280">@CORP.EXAMPLE</span>`)},
		{"Hostname", "relay.corp.example.attacker.test", htmlMonospace("relay.corp.example.attacker.test")},
		{"Hostname", "relay.corp.example-other.test", htmlMonospace("relay.corp.example-other.test")},
		{"Replies", "-", `<span style="color:#6b7280">-</span>`},
		{"Avg response", "-", `<span style="color:#6b7280">-</span>`},
	} {
		if got := formatReportCell(tc.value, tc.key, reportHTML, false, "corp.example"); got != tc.want {
			t.Errorf("%s %q: got %q, want %q", tc.key, tc.value, got, tc.want)
		}
		if got := formatReportCell(tc.value, tc.key, reportPlain, true, "corp.example"); got != tc.value {
			t.Errorf("plain value changed: %q", got)
		}
		if got := formatReportCell("-", "Replies", reportTerminal, true, ""); got != "\x1b[90m-\x1b[0m" {
			t.Errorf("missing grey terminal placeholder: %q", got)
		}
		if got := formatReportCell("-", "Replies", reportTerminal, false, ""); got != "-" {
			t.Errorf("unstyled terminal placeholder changed: %q", got)
		}
	}
}

func TestTechnicalHTMLCellsAndEmbeddedNames(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"AD domain", "corp.example"},
		{"User", "alice@CORP.EXAMPLE"},
		{"SPN", "smtp/relay"},
		{"Mail (from)", "alice@corp.example"},
		{"Port", "587"},
		{"Subject", "CN=AD CA, O=Example"},
		{"Cipher suite", "TLS_AES_256_GCM_SHA384"},
		{"Key exchange", "X25519MLKEM768"},
		{"Certificate signature", "SHA256-RSA"},
		{"Kerberos ticket encryption", "AES256-CTS-HMAC-SHA1-96; enctype=18"},
	} {
		got := formatReportCell(tc.value, tc.key, reportHTML, false, "corp.example")
		if !strings.HasPrefix(got, `<code style="font-family:`) || !strings.HasSuffix(got, "</code>") {
			t.Errorf("%q not monospace: %s", tc.key, got)
		}
		if got := formatReportCell(tc.value, tc.key, reportPlain, true, "corp.example"); got != tc.value {
			t.Errorf("plain value changed: %q", got)
		}
	}
	value := "[WARN] Use smtp/relay.corp.example for alice@corp.example on 192.0.2.1:587; TLS_AES_256_GCM_SHA384"
	got := formatReportCell(value, "", reportHTML, false, "corp.example")
	for _, want := range []string{
		`<span style="color:#a16207">[WARN] Use `,
		htmlMonospace(`smtp/relay<span style="color:#6b7280">.corp.example</span>`),
		htmlMonospace(`alice<span style="color:#6b7280">@corp.example</span>`),
		htmlMonospace("192.0.2.1:587"), htmlMonospace("TLS_AES_256_GCM_SHA384"),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing coloured technical content %q: %s", want, got)
		}
	}
	got = formatReportCell("Mail Jörg$@corp.example", "", reportHTML, false, "corp.example")
	if !strings.Contains(got, htmlMonospace(`Jörg$<span style="color:#6b7280">@corp.example</span>`)) {
		t.Fatalf("Unicode or machine-account principal was not monospace: %s", got)
	}
	got = formatReportCell("OK (CN=<smtp>; verified; TLS1.3)", "Transport security", reportHTML, false, "")
	if !strings.HasPrefix(got, `<strong style="color:#15803d">OK</strong> (`) ||
		!strings.Contains(got, htmlMonospace("CN=&lt;smtp&gt;")) ||
		!strings.Contains(got, htmlMonospace("TLS1.3")) || strings.Contains(got, "<smtp>") {
		t.Fatalf("CN, TLS escaping or green OK lost: %s", got)
	}
	report := reportTable{header: tblx.Row{"Property", "Cryptography"}, rows: []tblx.Row{{"Cipher suite", "TLS_AES_128_GCM_SHA256"}}}
	if !strings.Contains(report.render(reportHTML, false, ""), htmlMonospace("TLS_AES_128_GCM_SHA256")) {
		t.Fatal("technical property metadata was not propagated by table rendering")
	}
}

func TestNumericColumnClassificationBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name   string
		header tblx.Row
		rows   []tblx.Row
		want   []bool
	}{
		{name: "empty table returns a nonnil slice", want: []bool{}},
		{name: "empty header returns a nonnil slice", header: tblx.Row{}, want: []bool{}},
		{name: "header without observations", header: tblx.Row{"Count", "Value"}, want: []bool{false, false}},
		{
			name: "rows wider than header", header: tblx.Row{"Count"},
			rows: []tblx.Row{{"1", "label", "2ms"}}, want: []bool{true, false, true},
		},
		{
			name: "header wider than rows", header: tblx.Row{"Count", "Missing"},
			rows: []tblx.Row{{"1"}}, want: []bool{true, false},
		},
		{name: "strict majority", rows: []tblx.Row{{"1"}, {"label"}, {"2"}}, want: []bool{true}},
		{name: "tie stays textual", rows: []tblx.Row{{"1"}, {"label"}}, want: []bool{false}},
		{name: "missing cells count as labels", rows: []tblx.Row{{"1"}, {}}, want: []bool{false}},
		{name: "neutral cells do not vote", rows: []tblx.Row{{"1"}, {""}, {" - "}, {"  "}}, want: []bool{true}},
		{name: "only neutral cells", rows: []tblx.Row{{""}, {"-"}, {" "}}, want: []bool{false}},
		{
			name: "missing differs from neutral", header: tblx.Row{"Neutral", "Missing"},
			rows: []tblx.Row{{"1", "1"}, {""}}, want: []bool{true, false},
		},
		{
			name: "finite number syntax", rows: []tblx.Row{{"42", "-3.5", "+1e3", "0x1p+2", " 12 "}},
			want: []bool{true, true, true, true, true},
		},
		{name: "non-string values", rows: []tblx.Row{{17, true, nil}}, want: []bool{true, false, false}},
		{
			name: "strength syntax", rows: []tblx.Row{{"~128bit", "256bit", "~128", "~", "128BIT"}},
			want: []bool{true, true, true, false, false},
		},
		{
			name: "nonfinite and overflow", rows: []tblx.Row{{"NaN", "Inf", "+Inf", "-Inf", "1e309"}},
			want: []bool{false, false, false, false, false},
		},
		{
			name: "Go durations", rows: []tblx.Row{{"1h2m", "-500us", "+30.0s", "0"}},
			want: []bool{true, true, true, true},
		},
		{
			name: "human durations", rows: []tblx.Row{{"1 day", "+69 days", "+<1 minute", "Starts in 2 hours"}},
			want: []bool{true, true, true, true},
		},
		{
			name: "relative normalization order",
			rows: []tblx.Row{{"Expired 1 minute ago", "Expired 10.0ms ago", "Starts in Expired 1 day ago", "1 day ago"}},
			want: []bool{true, true, true, true},
		},
		{
			name: "malformed units stay textual", rows: []tblx.Row{{"1 fortnight", "~1s", "1msbit", "1  day", "1 day junk"}},
			want: []bool{false, false, false, false, false},
		},
		{
			name: "unavailable stays textual", rows: []tblx.Row{{"Unavailable", "Not reached", "metadata"}},
			want: []bool{false, false, false},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := reportTable{header: tt.header, rows: tt.rows}
			if got := report.numericColumns(); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("numeric columns = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestReportCellKeyBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name, date, want string
		header, row      tblx.Row
		column           int
	}{
		{name: "nil header property", want: reportProperty},
		{name: "empty header is not nil", header: tblx.Row{}},
		{name: "nil header value uses row label", row: tblx.Row{"Subject"}, column: 1, want: "Subject"},
		{name: "empty header has no label fallback", header: tblx.Row{}, column: 1},
		{
			name: "property header uses row label", header: tblx.Row{reportProperty, "Value"},
			row: tblx.Row{"Authentication", "OK"}, column: 1, want: "Authentication",
		},
		{
			name: "property fallback precedes column bounds", header: tblx.Row{reportProperty},
			row: tblx.Row{"Subject"}, column: 1, want: "Subject",
		},
		{
			name: "ordinary header uses column label", header: tblx.Row{"Name", "Value"},
			row: tblx.Row{"Subject", "value"}, column: 1, want: "Value",
		},
		{name: "non-string header", header: tblx.Row{42}, want: "42"},
		{name: "column beyond header", header: tblx.Row{"Name"}, column: 2},
		{name: "nil header beyond property pair", column: 2},
		{
			name: "same day wins over month and year", header: tblx.Row{reportValidityStart},
			row: tblx.Row{"2034-06-15 13:00"}, date: "2034-06-15", want: currentDayDateKey,
		},
		{
			name: "end date also uses calendar keys", header: tblx.Row{reportValidityEnd},
			row: tblx.Row{"2034-06-15"}, date: "2034-06-15", want: currentDayDateKey,
		},
		{
			name: "same month wins over year", header: tblx.Row{reportValidityStart},
			row: tblx.Row{"2034-06-16"}, date: "2034-06-15", want: currentMonthDateKey,
		},
		{
			name: "same year", header: tblx.Row{reportValidityEnd},
			row: tblx.Row{"2034-01-01"}, date: "2034-06-15", want: currentYearDateKey,
		},
		{
			name: "other year retains validity header", header: tblx.Row{reportValidityStart},
			row: tblx.Row{"2033-06-15"}, date: "2034-06-15", want: reportValidityStart,
		},
		{
			name: "unavailable retains validity header", header: tblx.Row{reportValidityStart},
			row: tblx.Row{"Unavailable"}, date: "2034-06-15", want: reportValidityStart,
		},
		{
			name: "empty value retains validity header", header: tblx.Row{reportValidityEnd},
			row: tblx.Row{""}, date: "2034-06-15", want: reportValidityEnd,
		},
		{
			name: "partial month prefix remains a prefix match", header: tblx.Row{reportValidityStart},
			row: tblx.Row{"2034-06-"}, date: "2034-06-15", want: currentMonthDateKey,
		},
		{
			name: "partial year prefix remains a prefix match", header: tblx.Row{reportValidityStart},
			row: tblx.Row{"2034-"}, date: "2034-06-15", want: currentYearDateKey,
		},
		{
			name: "short reference does not read row", header: tblx.Row{reportValidityStart},
			date: "2034-06-1", want: reportValidityStart,
		},
		{
			name: "long reference does not read row", header: tblx.Row{reportValidityEnd},
			date: "2034-06-150", want: reportValidityEnd,
		},
		{name: "missing reference does not read row", header: tblx.Row{reportValidityStart}, want: reportValidityStart},
		{name: "ordinary key does not read row", header: tblx.Row{"Name"}, date: "2034-06-15", want: "Name"},
		{
			name: "property fallback precedes validity header", header: tblx.Row{reportProperty, reportValidityEnd},
			row: tblx.Row{reportUser, "2034-06-15"}, column: 1, date: "2034-06-15", want: reportUser,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := reportTable{header: tt.header, currentDateUTC: tt.date}
			if got := report.cellKey(tt.row, tt.column); got != tt.want {
				t.Fatalf("cell key = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNumericColumnAlignment(t *testing.T) {
	report := reportTable{
		header: tblx.Row{"Name", "Replies", "Response", "Mixed", "Missing"},
		rows: []tblx.Row{
			{"one", "2", "7ms", "5", "-"},
			{"two", "-", "-", "label", "-"},
			{"three", "12", "100ms", "6", "-"},
		},
		configs: []reportColumnConfig{{number: 2, widthMin: 8}},
	}
	if got, want := report.numericColumns(), []bool{false, true, true, true, false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("numeric columns=%v, want %v", got, want)
	}

	html := report.render(reportHTML, false, "")
	for _, want := range []string{
		`text-align:right;padding:8px;border:1px solid #d1d5db;background:#f3f4f6">Replies`,
		`text-align:right;vertical-align:top;padding:8px;border:1px solid #d1d5db;white-space:pre-wrap">2`,
		`text-align:right;vertical-align:top;padding:8px;border:1px solid #d1d5db;white-space:pre-wrap">label`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing HTML alignment %q:\n%s", want, html)
		}
	}
	terminal := report.render(reportTerminal, false, "")
	if !strings.Contains(terminal, "│        2 │") || !strings.Contains(terminal, "│      7ms │") {
		t.Fatalf("numeric cells not right aligned / width config lost:\n%s", terminal)
	}
	if report.configs[0].align != 0 {
		t.Fatal("rendering mutated caller's column configs")
	}
}

func TestNumericColumnMajorityAndUnits(t *testing.T) {
	for _, test := range []struct {
		name   string
		values []string
		want   bool
	}{
		{"majority", []string{"1", "2", "label"}, true},
		{"tie", []string{"1", "label"}, false},
		{"mainly-text", []string{"1", "label", "other"}, false},
		{"missing-only", []string{"-", ""}, false},
		{"strength", []string{"~128bit", "~256bit", "Unavailable", "-"}, true},
		{"relative-time", []string{"1 day", "+69 days", "Starts in 2 hours", "Expired 1 minute ago"}, true},
		{"relative-short-time", []string{"+30.0s", "Expired 10.0ms ago", "+<1 minute"}, true},
		{"non-finite", []string{"NaN", "Inf", "-Inf"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			report := reportTable{header: tblx.Row{"Value"}}
			for _, value := range test.values {
				report.rows = append(report.rows, tblx.Row{value})
			}
			if got := report.numericColumns()[0]; got != test.want {
				t.Errorf("got right-aligned=%v, want %v", got, test.want)
			}
		})
	}
}

func TestExplicitSecurityColumnAlignmentInTerminalAndHTML(t *testing.T) {
	report := reportTable{
		header: tblx.Row{"NIST strength", "Age", "Remaining", "Details"},
		rows: []tblx.Row{
			{"~128bit", "1 day", "+69 days", "metadata"},
			{"Unavailable", "Unavailable", "Unavailable", "metadata"},
			{"Unavailable", "Unavailable", "Unavailable", "metadata"},
		},
		configs: []reportColumnConfig{
			{name: "NIST strength", widthMin: 20, align: tblx.AlignRight, alignHeader: tblx.AlignRight},
			{number: 2, widthMin: 20, align: tblx.AlignRight, alignHeader: tblx.AlignRight},
			{number: 3, widthMin: 20, align: tblx.AlignRight, alignHeader: tblx.AlignRight},
		},
	}
	original := append([]reportColumnConfig(nil), report.configs...)
	html := report.render(reportHTML, false, "")
	for _, label := range []string{"NIST strength", "Age", "Remaining"} {
		want := `text-align:right;padding:8px;border:1px solid #d1d5db;background:#f3f4f6">` + label
		if !strings.Contains(html, want) {
			t.Errorf("HTML header not right-aligned: %q:\n%s", label, html)
		}
	}
	for _, value := range []string{"~128bit", "1 day", "+69 days", "Unavailable"} {
		want := `text-align:right;vertical-align:top;padding:8px;border:1px solid #d1d5db;white-space:pre-wrap">` + value
		if !strings.Contains(html, want) {
			t.Errorf("HTML cell not right-aligned: %q:\n%s", value, html)
		}
	}
	terminal := report.render(reportTerminal, false, "")
	for _, value := range []string{"~128bit", "1 day", "+69 days", "Unavailable"} {
		want := "│ " + strings.Repeat(" ", 20-len(value)) + value + " │"
		if !strings.Contains(terminal, want) {
			t.Errorf("terminal cell not right-aligned: %q:\n%s", value, terminal)
		}
	}
	if !reflect.DeepEqual(report.configs, original) {
		t.Fatal("rendering changed caller-owned column configs")
	}
}
