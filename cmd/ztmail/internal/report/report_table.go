package report

import (
	"fmt"
	"html"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/tblx"
	"github.com/otuschhoff/tblx/cli"
)

type reportFormat int

const (
	reportTerminal reportFormat = iota
	reportPlain
	reportHTML
)

type reportColumnConfig struct {
	number      int
	name        string
	align       tblx.Align
	alignHeader tblx.Align
	widthMin    int
	widthMax    int
	softWrap    bool
}

type reportTable struct {
	header         tblx.Row
	rows           []tblx.Row
	configs        []reportColumnConfig
	currentDateUTC string
}

type reportFormatter struct {
	format        reportFormat
	color         bool
	domain        string
	domainPattern *regexp.Regexp
}

const (
	currentYearDateKey  = "Current-year date (UTC)"
	currentMonthDateKey = "Current-month date (UTC)"
	currentDayDateKey   = "Current-day date (UTC)"

	reportProperty         = "Property"
	reportAuthMethod       = "Authentication method"
	reportClientKey        = "Client certificate key"
	reportCredentialSource = "Cred source"
	reportUser             = "User"
	reportSPN              = "SPN"
	reportTicketEncryption = "Kerberos ticket encryption"
	reportSessionKey       = "Kerberos ticket session key"
	reportValidityStart    = "Start (UTC)"
	reportValidityEnd      = "End (UTC)"
	reportUnavailable      = "Unavailable"
	reportErrorColor       = "#b91c1c"
	reportWarningColor     = "#a16207"
	reportSuccessColor     = "#15803d"
	reportInfoColor        = "#0891b2"
	reportMutedColor       = "#6b7280"
	reportProtocolDNS      = "dns"
	reportProtocolKerberos = "kerberos"
	reportStatusFailed     = "FAIL"

	reportLabelWidth   = 36
	reportDetailColumn = 2
	reportDetailWidth  = 76
	reportRatingColumn = 3
	reportAgeColumn    = 4
	reportExpiryColumn = 5
	reportDay          = 24 * time.Hour

	datePrefixYear  = len("2006-")
	datePrefixMonth = len("2006-01-")
	datePrefixDay   = len("2006-01-02")
)

func reportColumn(number, width int) reportColumnConfig {
	return reportColumnConfig{number: number, widthMax: width}
}

func softWrappedReportColumn(number, width int) reportColumnConfig {
	config := reportColumn(number, width)
	config.softWrap = true
	return config
}

func rightAlignedReportColumn(number int) reportColumnConfig {
	config := reportColumn(number, 0)
	config.align, config.alignHeader = tblx.AlignRight, tblx.AlignRight
	return config
}

func (t reportTable) render(format reportFormat, color bool, domain string) string {
	formatter := reportFormatter{format: format, color: color, domain: domain, domainPattern: nil}
	numeric := t.alignedNumericColumns()
	if format == reportTerminal {
		return t.renderTerminal(&formatter, numeric)
	}
	if format == reportPlain {
		return t.renderPlain()
	}
	return t.renderMarkup(&formatter, numeric)
}

func (t reportTable) columnIndex(config reportColumnConfig) int {
	if config.number != 0 {
		return config.number - 1
	}
	for i, name := range t.header {
		if config.name == fmt.Sprint(name) {
			return i
		}
	}
	return -1
}

func (t reportTable) alignedNumericColumns() []bool {
	numeric := t.numericColumns()
	for _, config := range t.configs {
		if config.align != tblx.AlignRight {
			continue
		}
		column := t.columnIndex(config)
		if column >= 0 && column < len(numeric) {
			numeric[column] = true
		}
	}
	return numeric
}

func (t reportTable) terminalColumns(numeric []bool) []tblx.Column {
	if len(numeric) == 0 {
		return nil
	}
	columns := make([]tblx.Column, len(numeric))
	for i := range columns {
		if i < len(t.header) {
			columns[i].Header = fmt.Sprint(t.header[i])
		}
	}
	for _, config := range t.configs {
		if idx := t.columnIndex(config); idx >= 0 && idx < len(columns) {
			applyColumnConfig(&columns[idx], config)
		}
	}
	for i, right := range numeric {
		if !right {
			continue
		}
		columns[i].Align = tblx.AlignRight
		columns[i].CLI.AlignHeader = tblx.AlignRight
	}
	return columns
}

func applyColumnConfig(column *tblx.Column, config reportColumnConfig) {
	if config.align != tblx.AlignAuto {
		column.Align = config.align
	}
	if config.alignHeader != tblx.AlignAuto {
		column.CLI.AlignHeader = config.alignHeader
	}
	if config.widthMin > 0 {
		column.CLI.WidthMin = config.widthMin
	}
	if config.widthMax > 0 {
		column.CLI.WidthMax = config.widthMax
	}
	if config.softWrap {
		column.CLI.SoftWrap = true
	}
}

func (t reportTable) renderTerminal(formatter *reportFormatter, numeric []bool) string {
	columns := t.terminalColumns(numeric)
	rows := make([]tblx.Row, len(t.rows))
	for i, row := range t.rows {
		cells := make(tblx.Row, len(row))
		for j, cell := range row {
			cells[j] = formatter.describeReportCell(fmt.Sprint(cell), t.cellKey(row, j))
		}
		rows[i] = cells
	}
	model := tblx.Table{
		Columns: columns,
		Rows:    rows,
		CLI: tblx.CLITableHints{
			HideHeader: t.header == nil,
		},
	}
	return cli.Render(model, cli.Options{Style: tblx.StyleRounded, Color: formatter.color})
}

func (t reportTable) renderPlain() string {
	var result strings.Builder
	for i, row := range t.rows {
		if i > 0 && len(row) > 2 {
			result.WriteByte('\n')
		}
		writePlainRow(&result, t.header, row)
	}
	return strings.TrimSuffix(result.String(), "\n")
}

func writePlainRow(result *strings.Builder, header, row tblx.Row) {
	if header == nil {
		switch len(row) {
		case 0:
		case 1:
			fmt.Fprintf(result, "%v\n", row[0])
		default:
			fmt.Fprintf(result, "%v: %v\n", row[0], row[1])
		}
		return
	}
	for j, cell := range row {
		if j < len(header) {
			fmt.Fprintf(result, "%v: %v\n", header[j], cell)
		} else {
			fmt.Fprintf(result, "%v\n", cell)
		}
	}
}

func (t reportTable) writeHTMLHeader(result *strings.Builder, numeric []bool) {
	result.WriteString(`<div style="border:1px solid #d1d5db;border-radius:10px;overflow:hidden;margin:12px 0">` +
		`<table style="border-collapse:separate;border-spacing:0;border-radius:10px;width:100%">`)
	if t.header != nil {
		result.WriteString("<tr>")
		for column, label := range t.header {
			result.WriteString(`<th scope="col" style="text-align:`)
			result.WriteString(columnAlignment(numeric, column))
			result.WriteString(`;padding:8px;border:1px solid #d1d5db;background:#f3f4f6">`)
			result.WriteString(html.EscapeString(fmt.Sprint(label)))
			result.WriteString("</th>")
		}
		result.WriteString("</tr>")
	}
}

func (t reportTable) renderMarkup(formatter *reportFormatter, numeric []bool) string {
	var result strings.Builder
	if formatter.format == reportHTML {
		t.writeHTMLHeader(&result, numeric)
	}
	for _, row := range t.rows {
		result.WriteString("<tr>")
		for j, cell := range row {
			tag, scope := "td", ""
			if t.header == nil && j == 0 {
				tag, scope = "th", ` scope="row"`
			}
			result.WriteByte('<')
			result.WriteString(tag)
			result.WriteString(scope)
			result.WriteString(` style="text-align:`)
			result.WriteString(columnAlignment(numeric, j))
			result.WriteString(`;vertical-align:top;padding:8px;border:1px solid #d1d5db;white-space:pre-wrap">`)
			result.WriteString(formatter.formatMarkupCell(fmt.Sprint(cell), t.cellKey(row, j)))
			result.WriteString("</")
			result.WriteString(tag)
			result.WriteByte('>')
		}
		result.WriteString("</tr>")
	}
	if formatter.format == reportHTML {
		result.WriteString("</table></div>")
	}
	return strings.TrimSuffix(result.String(), "\n")
}

var reportNumericDuration = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]+)?|<1) (?:days?|hours?|minutes?)$`)

func (t reportTable) numericColumns() []bool {
	columns := len(t.header)
	for _, row := range t.rows {
		columns = max(columns, len(row))
	}
	numeric := make([]bool, columns)
	for column := range numeric {
		numbers, labels := 0, 0
		for _, row := range t.rows {
			if column >= len(row) {
				labels++
				continue
			}
			value := strings.TrimSpace(fmt.Sprint(row[column]))
			if value == "" || value == "-" {
				continue
			}
			if numericReportValue(value) {
				numbers++
				continue
			}
			labels++
		}
		numeric[column] = numbers > labels
	}
	return numeric
}

func numericReportValue(value string) bool {
	value = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(value, "Starts in "), "Expired "), " ago")
	number, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimPrefix(value, "~"), "bit"), 64)
	if err == nil && !math.IsNaN(number) && !math.IsInf(number, 0) {
		return true
	}
	if _, err := time.ParseDuration(value); err == nil {
		return true
	}
	return reportNumericDuration.MatchString(value)
}

func columnAlignment(numeric []bool, column int) string {
	if column < len(numeric) && numeric[column] {
		return "right"
	}
	return "left"
}

func (t reportTable) cellKey(row tblx.Row, column int) string {
	if t.header == nil && column == 0 {
		return reportProperty
	}
	if column == 1 && (t.header == nil || (len(t.header) > 0 && fmt.Sprint(t.header[0]) == reportProperty)) {
		return fmt.Sprint(row[0])
	}
	if column < len(t.header) {
		return t.validityCellKey(row, column, fmt.Sprint(t.header[column]))
	}
	return ""
}

func (t reportTable) validityCellKey(row tblx.Row, column int, key string) string {
	if (key == reportValidityStart || key == reportValidityEnd) && len(t.currentDateUTC) == datePrefixDay {
		value := fmt.Sprint(row[column])
		if strings.HasPrefix(value, t.currentDateUTC) {
			return currentDayDateKey
		}
		if strings.HasPrefix(value, t.currentDateUTC[:datePrefixMonth]) {
			return currentMonthDateKey
		}
		if strings.HasPrefix(value, t.currentDateUTC[:datePrefixYear]) {
			return currentYearDateKey
		}
	}
	return key
}

func (f *reportFormatter) describeReportCell(value, key string) tblx.Cell {
	if !f.color {
		return tblx.Cell{Text: value}
	}
	if cell, ok := describeSpecialReportCell(value, key); ok {
		return cell
	}
	tone, boldOK := reportCellTone(value, key)
	if boldOK {
		rest := strings.TrimPrefix(value, "OK")
		if rest == "" {
			return tblx.Cell{Text: "OK", Tone: tone, Bold: true}
		}
		okSpan := tblx.Span{Text: "OK", Tone: tone, Bold: true}
		restSpans := f.domainSpans(rest, tblx.ToneDefault)
		if len(restSpans) == 0 {
			return tblx.SpanCell(okSpan, tblx.Span{Text: rest})
		}
		spans := make([]tblx.Span, 0, 1+len(restSpans))
		spans = append(spans, okSpan)
		spans = append(spans, restSpans...)
		return tblx.SpanCell(spans...)
	}
	return f.domainCell(value, tone)
}

//nolint:nonamedreturns // Deferred HTML monospace wrapping must update the formatted result.
func (f *reportFormatter) formatMarkupCell(value, key string) (result string) {
	if f.format != reportHTML {
		return f.describeReportCell(value, key).TextValue()
	}
	technical := f.isHTMLTechnicalCell(value, key)
	if technical {
		defer func() { result = htmlMonospace(result) }()
	}
	if cell, ok := describeSpecialReportCell(value, key); ok {
		return renderHTMLCell(cell)
	}
	styled := f.styleBaseHTMLCell(value, key, technical)
	tone, boldOK := reportCellTone(value, key)
	if tone == tblx.ToneDefault {
		return styled
	}
	return applyHTMLTone(styled, tone, boldOK)
}

func (f *reportFormatter) isHTMLTechnicalCell(value, key string) bool {
	return f.format == reportHTML && technicalReportCell(key) &&
		value != "-" && value != "" && !strings.HasPrefix(value, reportUnavailable) &&
		!strings.HasPrefix(value, "Not reached")
}

func (f *reportFormatter) styleBaseHTMLCell(value, key string, technical bool) string {
	if !technical &&
		key != reportProperty && key != "Runtime breakdown" && key != "Step" && key != "Check" {
		return f.formatHTMLTechnical(value)
	}
	return renderHTMLCell(f.domainCell(value, tblx.ToneDefault))
}

func toneHTMLColor(tone tblx.Tone) string {
	switch tone {
	case tblx.ToneCritical:
		return reportErrorColor
	case tblx.ToneWarning:
		return reportWarningColor
	case tblx.ToneSuccess:
		return reportSuccessColor
	case tblx.ToneInfo:
		return reportInfoColor
	case tblx.ToneMuted:
		return reportMutedColor
	case tblx.ToneDefault, tblx.ToneEmphasis:
	}
	return ""
}

func applyHTMLTone(styled string, tone tblx.Tone, boldOK bool) string {
	shade := toneHTMLColor(tone)
	if shade == "" {
		return styled
	}
	if boldOK {
		return `<strong style="color:` + shade + `">OK</strong>` + strings.TrimPrefix(styled, "OK")
	}
	return `<span style="color:` + shade + `">` + styled + "</span>"
}

func renderHTMLText(text string, tone tblx.Tone, bold bool) string {
	escaped := html.EscapeString(text)
	shade := toneHTMLColor(tone)
	if shade == "" {
		return escaped
	}
	if bold {
		return `<strong style="color:` + shade + `">` + escaped + "</strong>"
	}
	return `<span style="color:` + shade + `">` + escaped + "</span>"
}

func renderHTMLCell(cell tblx.Cell) string {
	if len(cell.Spans) == 0 || cell.Text != "" {
		return renderHTMLText(cell.TextValue(), cell.Tone, cell.Bold)
	}
	var out strings.Builder
	for _, span := range cell.Spans {
		if span.Text == "" {
			continue
		}
		tone := span.Tone
		if tone == tblx.ToneDefault {
			tone = cell.Tone
		}
		out.WriteString(renderHTMLText(span.Text, tone, span.Bold || cell.Bold))
	}
	return out.String()
}

func describeSpecialReportCell(value, key string) (tblx.Cell, bool) {
	dimLength := 0
	switch key {
	case currentYearDateKey:
		dimLength = datePrefixYear
	case currentMonthDateKey:
		dimLength = datePrefixMonth
	case currentDayDateKey:
		dimLength = datePrefixDay
	}
	if dimLength > 0 && len(value) >= datePrefixDay {
		date, rest := value[:dimLength], value[dimLength:]
		if rest == "" {
			return tblx.StyledCell(date, tblx.ToneMuted), true
		}
		return tblx.SpanCell(
			tblx.Span{Text: date, Tone: tblx.ToneMuted},
			tblx.Span{Text: rest},
		), true
	}
	if key == reportCredentialSource {
		if cell, ok := describeCredentialSourceCell(value); ok {
			return cell, true
		}
	}
	if value == "-" {
		return tblx.StyledCell("-", tblx.ToneMuted), true
	}
	return tblx.Cell{}, false
}

func describeCredentialSourceCell(value string) (tblx.Cell, bool) {
	source, path, found := strings.Cut(value, " (")
	if found && strings.HasSuffix(path, ")") && fileBackedCredentialSource(source) {
		return tblx.SpanCell(
			tblx.Span{Text: source + " "},
			tblx.Span{Text: "(" + path, Tone: tblx.ToneMuted},
		), true
	}
	return tblx.Cell{}, false
}

func reportCellTone(value, key string) (tblx.Tone, bool) {
	if key == "Authentication" || key == "Transport security" {
		return securityStatusCellTone(value)
	}
	switch {
	case key == reportCredentialSource && strings.EqualFold(value, "password"):
		return tblx.ToneWarning, false
	case key == "Age" && value == "new":
		return tblx.ToneMuted, false
	case strings.HasPrefix(value, "[FAIL] "):
		return tblx.ToneCritical, false
	case strings.HasPrefix(value, "[WARN] ") || strings.HasPrefix(value, "[SKIP] "):
		return tblx.ToneWarning, false
	case strings.HasPrefix(value, "[INFO] "):
		return tblx.ToneInfo, false
	default:
		return tblx.ToneDefault, false
	}
}

func securityStatusCellTone(value string) (tblx.Tone, bool) {
	switch {
	case strings.Contains(value, "FAILED"):
		return tblx.ToneCritical, false
	case strings.HasPrefix(value, "WARNING:") || strings.Contains(value, "not independently confirmed") ||
		strings.Contains(value, "not confirmed") || strings.Contains(value, "not presented"):
		return tblx.ToneWarning, false
	case strings.HasPrefix(value, "OK") || strings.Contains(value, "verified"):
		return tblx.ToneSuccess, strings.HasPrefix(value, "OK")
	default:
		return tblx.ToneInfo, false
	}
}

func technicalReportCell(key string) bool {
	switch key {
	case "AD domain",
		"Realm",
		reportUser,
		"Mail (from)",
		"Mail",
		reportSPN,
		"Hostname",
		"Relay",
		"Target relay",
		"Port",
		"Client certificate subject",
		"Client certificate issuer",
		"Client certificate SHA256",
		reportClientKey,
		"Client certificate signature",
		"Server trust anchor SHA256",
		"Server root mode",
		reportAuthMethod,
		reportCredentialSource,
		"Discovered DC / service",
		"Protocol",
		"TLS version",
		"Subject",
		"Issuer",
		"Subject alternative names",
		"Cipher suite",
		"Key exchange",
		"Certificate key",
		"Certificate signature",
		reportTicketEncryption,
		reportSessionKey,
		"SSPI context protection",
		reportValidityStart,
		reportValidityEnd,
		currentYearDateKey,
		currentMonthDateKey,
		currentDayDateKey,
		"Start source",
		"Scope / parent":
		return true
	default:
		return false
	}
}

var reportTechnicalName = regexp.MustCompile(
	`CN=(?:"[^"]*"|[^,;()\n]+)` +
		`|[\p{L}\p{N}_.$+-]+(?:/[\p{L}\p{N}_.$+-]+)*@[[:alnum:]_.-]+` +
		`|\[[0-9a-fA-F:]+\](?::[0-9]+)?` +
		`|(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+)?` +
		`|[[:alnum:]_+-]+(?:\.[[:alnum:]_+-]+)*\.[a-zA-Z][[:alnum:]_-]*(?::[0-9]+)?` +
		`|(?i:smtp|ldap|host|HTTP|cifs|krbtgt|MSSQLSvc)/[[:alnum:]_.+-]+` +
		`|\b(?:TLS[ _]?v?1\.[23]|TLS_[A-Z0-9_]+|AES[0-9][A-Za-z0-9_-]*|` +
		`(?:RSA|ECDSA|Ed25519|X25519|SecP|P-)[A-Za-z0-9_-]*|SHA[0-9][A-Za-z0-9_-]*)\b`,
)

func htmlMonospace(styled string) string {
	return `<code style="font-family:Consolas,&#39;Liberation Mono&#39;,monospace;` +
		`font-size:inherit">` + styled + "</code>"
}

func formatHTMLTechnical(value, domain string) string {
	formatter := reportFormatter{format: reportHTML, domain: domain}
	return formatter.formatHTMLTechnical(value)
}

func (f *reportFormatter) formatHTMLTechnical(value string) string {
	var result strings.Builder
	last := 0
	for _, match := range reportTechnicalName.FindAllStringIndex(value, -1) {
		result.WriteString(renderHTMLCell(f.domainCell(value[last:match[0]], tblx.ToneDefault)))
		result.WriteString(htmlMonospace(renderHTMLCell(f.domainCell(value[match[0]:match[1]], tblx.ToneDefault))))
		last = match[1]
	}
	result.WriteString(renderHTMLCell(f.domainCell(value[last:], tblx.ToneDefault)))
	return result.String()
}

func (f *reportFormatter) domainCell(value string, baseTone tblx.Tone) tblx.Cell {
	spans := f.domainSpans(value, baseTone)
	if len(spans) == 0 {
		return tblx.Cell{Text: value, Tone: baseTone}
	}
	if len(spans) == 1 {
		return tblx.Cell{Text: spans[0].Text, Tone: spans[0].Tone}
	}
	return tblx.SpanCell(spans...)
}

func (f *reportFormatter) domainSpans(value string, baseTone tblx.Tone) []tblx.Span {
	if f.domain == "" || f.format == reportPlain || (f.format == reportTerminal && !f.color) {
		return nil
	}
	if f.domainPattern == nil {
		f.domainPattern = regexp.MustCompile(`(?i)[.@]` + regexp.QuoteMeta(f.domain) + `\b`)
	}
	matches := f.domainPattern.FindAllStringIndex(value, -1)
	if len(matches) == 0 {
		return nil
	}
	var spans []tblx.Span
	last := 0
	for _, match := range matches {
		if match[1] < len(value) && (value[match[1]] == '.' || value[match[1]] == '-') {
			continue
		}
		if match[0] > last {
			spans = append(spans, tblx.Span{Text: value[last:match[0]], Tone: baseTone})
		}
		spans = append(spans, tblx.Span{Text: value[match[0]:match[1]], Tone: tblx.ToneMuted})
		last = match[1]
	}
	if len(spans) == 0 {
		return nil
	}
	if last < len(value) {
		spans = append(spans, tblx.Span{Text: value[last:], Tone: baseTone})
	}
	return spans
}

func reportNote(format reportFormat, value string) string {
	if format == reportHTML {
		return "<p>" + formatHTMLTechnical(value, "") + "</p>"
	}
	return value
}
