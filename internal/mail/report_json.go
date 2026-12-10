package mail

import (
	"encoding/json"
	"fmt"
	"time"
)

const reportJSONSchemaVersion = 2

type jsonReportTable struct {
	ID      string     `json:"id"`
	Title   string     `json:"title"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
}

type jsonTestReport struct {
	SchemaVersion  int                  `json:"schema_version"`
	SnapshotAt     time.Time            `json:"snapshot_at"`
	SnapshotPhase  string               `json:"snapshot_phase"`
	Notes          []string             `json:"notes"`
	Tables         []jsonReportTable    `json:"tables"`
	Authentication AuthenticationResult `json:"authentication"`
}

func (r *TestReport) jsonSnapshot() ([]byte, error) {
	return r.jsonSnapshotTables(r.reportTables())
}

func (r *TestReport) jsonSnapshotTables(tables reportTables) ([]byte, error) {
	snapshot := jsonTestReport{
		SchemaVersion:  reportJSONSchemaVersion,
		SnapshotAt:     r.snapshotTime().UTC(),
		SnapshotPhase:  "after_transport_authentication_before_data",
		Authentication: r.authentication,
		Notes: []string{
			"DATA acceptance, QUIT and final cleanup are not included; consult the local report.",
			"This report contains account names, credential paths and internal topology. Review before sharing.",
			"TLS-only mode has no SMTP AUTH confirmation; certificate presentation is not relay " +
				"authorization or DATA acceptance.",
		},

		Tables: nil,
	}
	appendTable := func(id, title string, source reportTable) {
		snapshot.Tables = append(snapshot.Tables, jsonReportTableFrom(id, title, source))
	}
	appendTable("summary", "Summary", tables.summary)
	if issues := tables.issues; len(issues.rows) > 0 {
		appendTable("issues", "Checks / issues", issues)
	}
	if r.debug {
		appendTable("runtime", "Runtime breakdown", tables.runtime)
		dcs := tables.dcs
		if len(dcs.rows) > 0 {
			appendTable("dc_observations", "DC observations", dcs)
		} else {
			snapshot.Notes = append(snapshot.Notes, noDCResponseLatencies)
		}
		if r.verbose {
			appendTable("step_timings", "Step timings", tables.timings)
		}
		appendTable("tls", "Server TLS certificate / connection", tables.tls)
		appendTable("authentication", "Authentication evidence / local client certificate", tables.authentication)
		appendTable("crypto", "Cryptography (TLS / Kerberos)", tables.crypto)
		appendTable("validity", "Validity (TLS certificates / Kerberos)", tables.validity)
		snapshot.Notes = append(snapshot.Notes,
			"Runtime intervals overlap and are counted once; detailed step durations are not additive.",
			r.cryptoNote(),
			validityReportNote,
		)
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode testmail JSON report: %w", err)
	}
	return append(data, '\n'), nil
}

func reportCellString(cell any) string {
	if s, ok := cell.(string); ok {
		return s
	}
	return fmt.Sprint(cell)
}

func jsonReportTableFrom(id, title string, source reportTable) jsonReportTable {
	result := jsonReportTable{
		ID: id, Title: title, Rows: make([][]string, len(source.rows)),
		Columns: nil,
	}
	if source.header == nil {
		result.Columns = []string{"Key", "Value"}
	} else {
		result.Columns = make([]string, len(source.header))
		for i, column := range source.header {
			result.Columns[i] = reportCellString(column)
		}
	}
	for i, row := range source.rows {
		result.Rows[i] = make([]string, len(row))
		for j, cell := range row {
			result.Rows[i][j] = reportCellString(cell)
		}
	}
	return result
}
