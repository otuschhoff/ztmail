package mail

import (
	"fmt"
	"html"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
}

func (t reportTable) softWrapWidths(count int) []int {
	var widths []int
	for _, config := range t.configs {
		if !config.softWrap || config.widthMax <= 0 {
			continue
		}
		if idx := t.columnIndex(config); idx >= 0 && idx < count {
			if widths == nil {
				widths = make([]int, count)
			}
			widths[idx] = config.widthMax
		}
	}
	return widths
}

func softWrapText(value string, width int) string {
	if width <= 0 || value == "" {
		return value
	}
	if !strings.Contains(value, "\n") && utf8.RuneCountInString(tblx.StripANSI(value)) <= width {
		return value
	}
	var out strings.Builder
	out.Grow(len(value))
	firstLine := true
	activeSGR := ""
	for line := range strings.SplitSeq(value, "\n") {
		if !firstLine {
			writeWrappedNewline(&out, activeSGR)
		}
		firstLine = false
		activeSGR = writeSoftWrappedLine(&out, line, width, activeSGR)
	}
	return out.String()
}

func writeWrappedNewline(out *strings.Builder, activeSGR string) {
	if activeSGR != "" {
		out.WriteString(tblx.ANSIReset)
	}
	out.WriteByte('\n')
	if activeSGR != "" {
		out.WriteString(activeSGR)
	}
}

func updateActiveSGR(active, token string) string {
	if !strings.Contains(token, "\x1b[") {
		return active
	}
	for _, seq := range tblx.ANSIPattern.FindAllString(token, -1) {
		if seq == tblx.ANSIReset || seq == "\x1b[m" {
			active = ""
		} else {
			active += seq
		}
	}
	return active
}

func writeSoftWrappedLine(out *strings.Builder, line string, width int, activeSGR string) string {
	if utf8.RuneCountInString(tblx.StripANSI(line)) <= width {
		out.WriteString(line)
		return updateActiveSGR(activeSGR, line)
	}
	words := strings.Fields(line)
	lineLen := 0
	for i, word := range words {
		wordLen := utf8.RuneCountInString(tblx.StripANSI(word))
		if i > 0 {
			if lineLen+1+wordLen > width {
				writeWrappedNewline(out, activeSGR)
				lineLen = 0
			} else {
				out.WriteByte(' ')
				lineLen++
			}
		}
		out.WriteString(word)
		lineLen += wordLen
		activeSGR = updateActiveSGR(activeSGR, word)
	}
	return activeSGR
}

func (t reportTable) renderTerminal(formatter *reportFormatter, numeric []bool) string {
	columns := t.terminalColumns(numeric)
	wrapWidths := t.softWrapWidths(len(columns))
	rows := make([]tblx.Row, len(t.rows))
	for i, row := range t.rows {
		cells := make(tblx.Row, len(row))
		for j, cell := range row {
			formatted := formatter.formatReportCell(fmt.Sprint(cell), t.cellKey(row, j))
			if j < len(wrapWidths) && wrapWidths[j] > 0 {
				formatted = softWrapText(formatted, wrapWidths[j])
			}
			cells[j] = formatted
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
		if t.header == nil {
			fmt.Fprintf(&result, "%v: %v\n", row[0], row[1])
		} else {
			for j, cell := range row {
				fmt.Fprintf(&result, "%v: %v\n", t.header[j], cell)
			}
		}
	}
	return strings.TrimSuffix(result.String(), "\n")
}

func (t reportTable) writeHTMLHeader(result *strings.Builder, numeric []bool) {
	result.WriteString(`<div style="border:1px solid #d1d5db;border-radius:10px;overflow:hidden;margin:12px 0">` +
		`<table style="border-collapse:separate;border-spacing:0;border-radius:10px;width:100%">`)
	if t.header != nil {
		result.WriteString("<tr>")
		for column, label := range t.header {
			result.WriteString(`<th scope="col" style="text-align:` + columnAlignment(numeric, column) +
				`;padding:8px;border:1px solid #d1d5db;background:#f3f4f6">` +
				html.EscapeString(fmt.Sprint(label)) + "</th>")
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
			result.WriteString(
				"<" + tag + scope + ` style="text-align:` + columnAlignment(
					numeric,
					j,
				) + `;vertical-align:top;padding:8px;border:1px solid #d1d5db;white-space:pre-wrap">` +
					formatter.formatReportCell(
						fmt.Sprint(cell),
						t.cellKey(row, j),
					) + "</" + tag + ">",
			)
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
	if (key == reportValidityStart || key == reportValidityEnd) && len(t.currentDateUTC) == 10 {
		value := fmt.Sprint(row[column])
		if strings.HasPrefix(value, t.currentDateUTC) {
			return currentDayDateKey
		}
		if strings.HasPrefix(value, t.currentDateUTC[:8]) {
			return currentMonthDateKey
		}
		if strings.HasPrefix(value, t.currentDateUTC[:5]) {
			return currentYearDateKey
		}
	}
	return key
}

func formatReportCell(value, key string, format reportFormat, color bool, domain string) string {
	formatter := reportFormatter{
		format: format, color: color, domain: domain,
		domainPattern: nil,
	}
	return formatter.formatReportCell(value, key)
}

//nolint:nonamedreturns // Deferred HTML monospace wrapping must update the formatted result.
func (f *reportFormatter) formatReportCell(value, key string) (result string) {
	technical := f.isHTMLTechnicalCell(value, key)
	if technical {
		defer func() { result = htmlMonospace(result) }()
	}
	styled := f.styleBaseCell(value, key, technical)
	if f.format == reportPlain || (f.format == reportTerminal && !f.color) {
		return styled
	}
	if cell, formatted := formatSpecialReportCell(value, key, f.format); formatted {
		return cell
	}
	shade, ansi, ok := reportCellStyle(value, key)
	if shade == "" {
		return styled
	}
	return applyCellColor(styled, shade, ansi, ok, f.format)
}

func (f *reportFormatter) isHTMLTechnicalCell(value, key string) bool {
	return f.format == reportHTML && technicalReportCell(key) &&
		value != "-" && value != "" && !strings.HasPrefix(value, reportUnavailable) &&
		!strings.HasPrefix(value, "Not reached")
}

func (f *reportFormatter) styleBaseCell(value, key string, technical bool) string {
	if f.format == reportHTML && !technical &&
		key != reportProperty && key != "Runtime breakdown" && key != "Step" && key != "Check" {
		return f.formatHTMLTechnical(value)
	}
	return f.formatDomain(value)
}

func applyCellColor(styled, shade, ansi string, ok bool, format reportFormat) string {
	if ok {
		if format == reportHTML {
			return `<strong style="color:` + shade + `">OK</strong>` + strings.TrimPrefix(styled, "OK")
		}
		return tblx.ANSIBold + ansi + "OK" + tblx.ANSIReset + strings.TrimPrefix(styled, "OK")
	}
	if format == reportHTML {
		return `<span style="color:` + shade + `">` + styled + "</span>"
	}
	return ansi + styled + tblx.ANSIReset
}

func formatSpecialReportCell(value, key string, format reportFormat) (string, bool) {
	dimLength := 0
	switch key {
	case currentYearDateKey:
		dimLength = 5
	case currentMonthDateKey:
		dimLength = 8
	case currentDayDateKey:
		dimLength = 10
	}
	if dimLength > 0 && len(value) >= 10 {
		date, rest := value[:dimLength], value[dimLength:]
		if format == reportHTML {
			return `<span style="color:` + reportMutedColor + `">` + html.EscapeString(date) + "</span>" + html.EscapeString(rest), true
		}
		return tblx.Grey(date) + rest, true
	}
	if key == reportCredentialSource {
		if cell, formatted := formatCredentialSourceCell(value, format); formatted {
			return cell, true
		}
	}
	if value == "-" {
		if format == reportHTML {
			return `<span style="color:` + reportMutedColor + `">-</span>`, true
		}
		return tblx.Grey("-"), true
	}
	return "", false
}

func formatCredentialSourceCell(value string, format reportFormat) (string, bool) {
	source, path, found := strings.Cut(value, " (")
	if found && strings.HasSuffix(path, ")") && fileBackedCredentialSource(source) {
		path = "(" + path
		if format == reportHTML {
			return html.EscapeString(source) + ` <span style="color:` + reportMutedColor + `">` + html.EscapeString(path) + "</span>", true
		}
		return source + " " + tblx.Grey(path), true
	}
	return "", false
}

func reportCellStyle(value, key string) (string, string, bool) {
	if key == "Authentication" || key == "Transport security" {
		return securityStatusCellStyle(value)
	}
	switch {
	case key == reportCredentialSource && strings.EqualFold(value, "password"):
		return reportWarningColor, tblx.ANSIYellow, false
	case key == "Age" && value == "new":
		return reportMutedColor, tblx.ANSIGrey, false
	case strings.HasPrefix(value, "[FAIL] "):
		return reportErrorColor, tblx.ANSIRed, false
	case strings.HasPrefix(value, "[WARN] ") || strings.HasPrefix(value, "[SKIP] "):
		return reportWarningColor, tblx.ANSIYellow, false
	case strings.HasPrefix(value, "[INFO] "):
		return reportInfoColor, tblx.ANSICyan, false
	default:
		return "", tblx.ANSICyan, false
	}
}

func securityStatusCellStyle(value string) (string, string, bool) {
	switch {
	case strings.Contains(value, "FAILED"):
		return reportErrorColor, tblx.ANSIRed, false
	case strings.HasPrefix(value, "WARNING:") || strings.Contains(value, "not independently confirmed") ||
		strings.Contains(value, "not confirmed") || strings.Contains(value, "not presented"):
		return reportWarningColor, tblx.ANSIYellow, false
	case strings.HasPrefix(value, "OK") || strings.Contains(value, "verified"):
		return reportSuccessColor, tblx.ANSIGreen, strings.HasPrefix(value, "OK")
	default:
		return reportInfoColor, tblx.ANSICyan, false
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
	formatter := reportFormatter{
		format: reportHTML, domain: domain,
		color:         false,
		domainPattern: nil,
	}
	return formatter.formatHTMLTechnical(value)
}

func (f *reportFormatter) formatHTMLTechnical(value string) string {
	var result strings.Builder
	last := 0
	for _, match := range reportTechnicalName.FindAllStringIndex(value, -1) {
		result.WriteString(f.formatDomain(value[last:match[0]]))
		result.WriteString(htmlMonospace(f.formatDomain(value[match[0]:match[1]])))
		last = match[1]
	}
	result.WriteString(f.formatDomain(value[last:]))
	return result.String()
}

func formatDomain(value string, format reportFormat, color bool, domain string) string {
	if domain == "" || format == reportPlain || (format == reportTerminal && !color) {
		if format == reportHTML {
			return html.EscapeString(value)
		}
		return value
	}
	formatter := reportFormatter{
		format: format, color: color, domain: domain,
		domainPattern: nil,
	}
	return formatter.formatDomain(value)
}

func (f *reportFormatter) formatDomain(value string) string {
	format, color, domain := f.format, f.color, f.domain
	escape := func(value string) string {
		if format == reportHTML {
			return html.EscapeString(value)
		}
		return value
	}
	if domain == "" || format == reportPlain || (format == reportTerminal && !color) {
		return escape(value)
	}
	if f.domainPattern == nil {
		f.domainPattern = regexp.MustCompile(`(?i)[.@]` + regexp.QuoteMeta(domain) + `\b`)
	}
	var result strings.Builder
	last := 0
	for _, match := range f.domainPattern.FindAllStringIndex(value, -1) {
		if match[1] < len(value) && (value[match[1]] == '.' || value[match[1]] == '-') {
			continue
		}
		result.WriteString(escape(value[last:match[0]]))
		part := escape(value[match[0]:match[1]])
		if format == reportHTML {
			result.WriteString(`<span style="color:` + reportMutedColor + `">` + part + "</span>")
		} else {
			result.WriteString(tblx.Grey(part))
		}
		last = match[1]
	}
	result.WriteString(escape(value[last:]))
	return result.String()
}

func reportNote(format reportFormat, value string) string {
	if format == reportHTML {
		return "<p>" + formatHTMLTechnical(value, "") + "</p>"
	}
	return value
}
