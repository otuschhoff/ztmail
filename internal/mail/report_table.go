package mail

import (
	"fmt"
	"html"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

type reportFormat int

const (
	reportTerminal reportFormat = iota
	reportPlain
	reportHTML
)

type reportTable struct {
	header         table.Row
	rows           []table.Row
	configs        []table.ColumnConfig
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
	reportWarningColor     = "#a16207"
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

func reportColumn(number, width int) table.ColumnConfig {
	var config table.ColumnConfig
	config.Number, config.WidthMax = number, width
	return config
}

func softWrappedReportColumn(number, width int) table.ColumnConfig {
	config := reportColumn(number, width)
	config.WidthMaxEnforcer = text.WrapSoft
	return config
}

func rightAlignedReportColumn(number int) table.ColumnConfig {
	config := reportColumn(number, 0)
	config.Align, config.AlignHeader = text.AlignRight, text.AlignRight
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

func (t reportTable) columnIndex(config table.ColumnConfig) int {
	if config.Number != 0 {
		return config.Number - 1
	}
	for i, name := range t.header {
		if config.Name == fmt.Sprint(name) {
			return i
		}
	}
	return -1
}

func (t reportTable) alignedNumericColumns() []bool {
	numeric := t.numericColumns()
	for _, config := range t.configs {
		if config.Align != text.AlignRight {
			continue
		}
		column := t.columnIndex(config)
		if column >= 0 && column < len(numeric) {
			numeric[column] = true
		}
	}
	return numeric
}

func (t reportTable) terminalColumnConfigs(numeric []bool) []table.ColumnConfig {
	configs := append([]table.ColumnConfig(nil), t.configs...)
	for column, right := range numeric {
		if !right {
			continue
		}
		index := -1
		for i, config := range configs {
			matchesNumber := config.Number == column+1
			matchesName := config.Number == 0 && column < len(t.header) && config.Name == fmt.Sprint(t.header[column])
			if matchesNumber || matchesName {
				index = i
				break
			}
		}
		if index < 0 {
			var config table.ColumnConfig
			config.Number = column + 1
			configs = append(configs, config)
			index = len(configs) - 1
		}
		configs[index].Align, configs[index].AlignHeader = text.AlignRight, text.AlignRight
	}
	return configs
}

func (t reportTable) renderTerminal(formatter *reportFormatter, numeric []bool) string {
	writer := table.NewWriter()
	style := table.StyleRounded
	if formatter.color {
		style.Color.Border = text.Colors{text.FgHiBlack}
		style.Color.Separator = text.Colors{text.FgHiBlack}
	}
	writer.SetStyle(style)
	writer.SetColumnConfigs(t.terminalColumnConfigs(numeric))
	if t.header != nil {
		writer.AppendHeader(t.header)
	}
	for _, row := range t.rows {
		cells := make(table.Row, len(row))
		for j, cell := range row {
			cells[j] = formatter.formatReportCell(fmt.Sprint(cell), t.cellKey(row, j))
		}
		writer.AppendRow(cells)
	}
	return writer.Render()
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

func (t reportTable) cellKey(row table.Row, column int) string {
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

func (t reportTable) validityCellKey(row table.Row, column int, key string) string {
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

func applyCellColor(styled, shade string, ansi text.Color, ok bool, format reportFormat) string {
	if ok {
		if format == reportHTML {
			return `<strong style="color:` + shade + `">OK</strong>` + strings.TrimPrefix(styled, "OK")
		}
		return text.Bold.EscapeSeq() + ansi.EscapeSeq() + "OK" + text.Reset.EscapeSeq() + strings.TrimPrefix(styled, "OK")
	}
	if format == reportHTML {
		return `<span style="color:` + shade + `">` + styled + "</span>"
	}
	return ansi.EscapeSeq() + styled + text.Reset.EscapeSeq()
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
			return `<span style="color:#6b7280">` + html.EscapeString(date) + "</span>" + html.EscapeString(rest), true
		}
		return text.FgHiBlack.EscapeSeq() + date + text.Reset.EscapeSeq() + rest, true
	}
	if key == reportCredentialSource {
		if cell, formatted := formatCredentialSourceCell(value, format); formatted {
			return cell, true
		}
	}
	if value == "-" {
		if format == reportHTML {
			return `<span style="color:#6b7280">-</span>`, true
		}
		return text.FgHiBlack.EscapeSeq() + "-" + text.Reset.EscapeSeq(), true
	}
	return "", false
}

func formatCredentialSourceCell(value string, format reportFormat) (string, bool) {
	source, path, found := strings.Cut(value, " (")
	if found && strings.HasSuffix(path, ")") &&
		(strings.EqualFold(source, "ccache") || strings.EqualFold(source, "keytab")) {
		path = "(" + path
		if format == reportHTML {
			return html.EscapeString(source) + ` <span style="color:#6b7280">` + html.EscapeString(path) + "</span>", true
		}
		return source + " " + text.FgHiBlack.EscapeSeq() + path + text.Reset.EscapeSeq(), true
	}
	return "", false
}

func reportCellStyle(value, key string) (string, text.Color, bool) {
	if key == "Authentication" || key == "Transport security" {
		return securityStatusCellStyle(value)
	}
	switch {
	case key == reportCredentialSource && strings.EqualFold(value, "password"):
		return reportWarningColor, text.FgYellow, false
	case key == "Age" && value == "new":
		return "#6b7280", text.FgHiBlack, false
	case strings.HasPrefix(value, "[FAIL] "):
		return "#b91c1c", text.FgRed, false
	case strings.HasPrefix(value, "[WARN] ") || strings.HasPrefix(value, "[SKIP] "):
		return reportWarningColor, text.FgYellow, false
	case strings.HasPrefix(value, "[INFO] "):
		return "#0891b2", text.FgCyan, false
	default:
		return "", text.FgCyan, false
	}
}

func securityStatusCellStyle(value string) (string, text.Color, bool) {
	switch {
	case strings.Contains(value, "FAILED"):
		return "#b91c1c", text.FgRed, false
	case strings.HasPrefix(value, "WARNING:") || strings.Contains(value, "not independently confirmed") ||
		strings.Contains(value, "not confirmed") || strings.Contains(value, "not presented"):
		return reportWarningColor, text.FgYellow, false
	case strings.HasPrefix(value, "OK") || strings.Contains(value, "verified"):
		return "#15803d", text.FgGreen, strings.HasPrefix(value, "OK")
	default:
		return "#0891b2", text.FgCyan, false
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
			result.WriteString(`<span style="color:#6b7280">` + part + "</span>")
		} else {
			result.WriteString(text.FgHiBlack.EscapeSeq() + part + text.Reset.EscapeSeq())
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
