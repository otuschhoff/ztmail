package mail

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

const (
	testEtypeAES128 = 17
	testEtypeAES256 = 18
	testEtypeRC4    = 23
)

var testEtypeNames = map[int32]string{
	3:               "des-cbc-md5",
	16:              "des3-cbc-sha1-kd",
	testEtypeAES128: "aes128-cts-hmac-sha1-96",
	testEtypeAES256: "aes256-cts-hmac-sha1-96",
	19:              "aes128-cts-hmac-sha256-128",
	20:              "aes256-cts-hmac-sha384-192",
	testEtypeRC4:    "rc4-hmac",
	24:              "rc4-hmac-exp",
}

func testMetadataField[T any](value T, source kerberos.MetadataProvenance) kerberos.MetadataField[T] {
	return kerberos.MetadataField[T]{Value: value, Available: true, Provenance: source}
}

func testEnctype(id int32, bits int) kerberos.EnctypeMetadata {
	return kerberos.EnctypeMetadata{
		ID:             testMetadataField(id, kerberos.MetadataTicket),
		Name:           testMetadataField(testEtypeNames[id], kerberos.MetadataEnctypeRegistry),
		NominalKeyBits: testMetadataField(bits, kerberos.MetadataEnctypeRegistry),
	}
}

func testTicketMetadata(now time.Time) kerberos.TicketMetadata {
	return kerberos.TicketMetadata{
		Service:          testMetadataField("smtp/mailgw.corp.example", kerberos.MetadataTicket),
		Realm:            testMetadataField("CORP.EXAMPLE", kerberos.MetadataTicket),
		TicketEncryption: testEnctype(testEtypeAES128, 128),
		SessionKey:       testEnctype(testEtypeAES256, 256),
		AuthTime:         testMetadataField(now.Add(-2*time.Hour), kerberos.MetadataCredential),
		StartTime:        kerberos.MetadataField[time.Time]{Reason: kerberos.MetadataNotRetained},
		ValidFrom:        testMetadataField(now.Add(-2*time.Hour), kerberos.MetadataNormalizedStart),
		EndTime:          testMetadataField(now.Add(8*time.Hour), kerberos.MetadataCredential),
	}
}

func securityTableRow(t *testing.T, source reportTable, label string) table.Row {
	t.Helper()
	for _, row := range source.rows {
		if row[0] == label {
			return row
		}
	}
	t.Fatalf("missing row %q in %v", label, source.rows)
	return nil
}

func TestCertificateCryptoTableBoundaries(t *testing.T) {
	key128 := &CertificateInfo{PublicKey: "local key", ClassicalKeyStrength: 128}
	key256 := &CertificateInfo{PublicKey: "large local key", ClassicalKeyStrength: 256}
	tests := []struct {
		name        string
		certificate *CertificateInfo
		presented   bool
		tlsStrength int
		tlsRows     []table.Row
		key         string
		rating      string
		overall     string
	}{
		{
			name: "no configured certificate",
			key:  "Not presented / unavailable", rating: "Unavailable", overall: "Unavailable",
		},
		{
			name: "presentation without local metadata", presented: true, tlsStrength: 128,
			key: "Not presented / unavailable", rating: "Unavailable", overall: "Unavailable",
		},
		{
			name: "configured but not presented", certificate: key128, tlsStrength: 256,
			key: "local key (local configured metadata)", rating: "~128bit", overall: "Unavailable",
		},
		{
			name: "presented without tls strength", certificate: key128, presented: true,
			key: "local key (local configured metadata)", rating: "~128bit", overall: "Unavailable",
		},
		{
			name:        "presented without local strength",
			certificate: &CertificateInfo{PublicKey: "unknown local key"}, presented: true, tlsStrength: 128,
			key: "unknown local key (local configured metadata)", rating: "Unavailable", overall: "Unavailable",
		},
		{
			name: "tls is weaker", certificate: key256, presented: true, tlsStrength: 112,
			key: "large local key (local configured metadata)", rating: "~256bit", overall: "~112bit",
		},
		{
			name: "client key is weaker", certificate: key128, presented: true, tlsStrength: 256,
			key: "local key (local configured metadata)", rating: "~128bit", overall: "~128bit",
		},
		{
			name: "equal strengths", certificate: key128, presented: true, tlsStrength: 128,
			key: "local key (local configured metadata)", rating: "~128bit", overall: "~128bit",
		},
		{
			name: "existing tls rows retain order", certificate: key128, presented: true, tlsStrength: 192,
			tlsRows: []table.Row{
				{"TLS cipher", "first detail", "~256bit"},
				{"TLS certificate key", "second detail", "~192bit"},
			},
			key: "local key (local configured metadata)", rating: "~128bit", overall: "~128bit",
		},
	}
	for _, method := range []AuthMode{AuthMTLS, AuthMTLSExternal} {
		t.Run(string(method), func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					report := NewTestReport(io.Discard, false)
					report.authentication = AuthenticationResult{
						Method: method, ClientCertificate: tt.certificate, ClientCertificatePresented: tt.presented,
					}
					report.tlsStrength, report.tlsCrypto = tt.tlsStrength, tt.tlsRows
					report.ticketMetadata = testTicketMetadata(fixtureEpoch)
					rows := []table.Row{{"TLS cryptography", "TLS not established / unavailable", "Unavailable"}}
					if len(tt.tlsRows) > 0 {
						rows = append([]table.Row(nil), tt.tlsRows...)
					}
					rows = append(rows,
						table.Row{"Client certificate key", tt.key, tt.rating},
						table.Row{"Kerberos ticket encryption", "Not applicable (certificate authentication)", "-"},
						table.Row{"Kerberos ticket session key", "Not applicable (certificate authentication)", "-"},
						table.Row{"Overall strength", "Weakest observable TLS / local client key; not relay authorization", tt.overall},
					)
					if tt.overall == "Unavailable" {
						rows = append(rows, table.Row{
							"Overall estimate limitation",
							"Client presentation or strictly verified TLS strength unavailable; no trust/authorization estimate",
							"-",
						})
					}
					want := reportTable{
						header: table.Row{"Property", "Cryptography", "NIST strength"}, rows: rows,
						configs: []table.ColumnConfig{
							reportColumn(reportDetailColumn, reportDetailWidth),
							rightAlignedReportColumn(reportRatingColumn),
						},
					}
					if got := report.cryptoTable(); !reflect.DeepEqual(got, want) {
						t.Fatalf("certificate crypto table:\ngot  %#v\nwant %#v", got, want)
					}
				})
			}
		})
	}
}

func TestKerberosCryptoLimitationBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name        string
		tlsStrength int
		tlsReason   string
		want        string
	}{
		{name: "missing tls and ticket", want: "TLS strength unavailable"},
		{name: "tls reason takes precedence", tlsReason: "specific TLS limitation", want: "specific TLS limitation"},
		{
			name: "ticket unavailable with known tls", tlsStrength: 128,
			want: "Kerberos ticket encryption or session-key strength unavailable / not rated",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := NewTestReport(io.Discard, false)
			report.tlsStrength, report.tlsStrengthReason = tt.tlsStrength, tt.tlsReason
			source := report.cryptoTable()
			if got := securityTableRow(t, source, "Overall estimate limitation"); !reflect.DeepEqual(got, table.Row{
				"Overall estimate limitation", tt.want, "-",
			}) {
				t.Fatalf("limitation precedence: got %v, want %q", got, tt.want)
			}
			if got := securityTableRow(t, source, "Overall strength")[2]; got != "Unavailable" {
				t.Fatalf("missing ticket data received an overall rating: %v", got)
			}
		})
	}
}

func TestValidityTableConstructionBoundaries(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	tlsUnavailable := table.Row{
		"TLS certificate", "Unavailable (context_not_established)", "Unavailable (context_not_established)",
		"Unavailable (context_not_established)", "Unavailable (context_not_established)", "-",
	}
	ticketUnavailable := table.Row{
		"Kerberos SMTP service ticket", "Unavailable (not_provided)", "Unavailable (not_provided)",
		"Unavailable (not_provided)", "Unavailable (not_provided)", "-",
	}
	ticketInapplicable := table.Row{
		"Kerberos SMTP service ticket", "Not applicable", "Not applicable", "-", "-", "certificate authentication",
	}
	tests := []struct {
		name         string
		method       AuthMode
		certificate  *CertificateInfo
		certificates []certificateValidity
		metadata     kerberos.TicketMetadata
		rows         []table.Row
	}{
		{
			name: "no certificates or ticket", rows: []table.Row{tlsUnavailable, ticketUnavailable},
		},
		{
			name: "certificate mode without local leaf", method: AuthMTLS,
			metadata: testTicketMetadata(now), rows: []table.Row{tlsUnavailable, ticketInapplicable},
		},
		{
			name: "external mode local leaf without presentation", method: AuthMTLSExternal,
			certificate: &CertificateInfo{NotBefore: now.Add(-10 * time.Minute), NotAfter: now.Add(time.Hour)},
			metadata:    testTicketMetadata(now),
			rows: []table.Row{
				tlsUnavailable,
				{
					"Client certificate (local configured leaf)", "2026-11-03 11:50", "2026-11-03 13:00",
					"10 minutes", "+1 hour", "client_certificate_local",
				},
				ticketInapplicable,
			},
		},
		{
			name: "zero local leaf timestamps", method: AuthMTLS, certificate: &CertificateInfo{},
			rows: []table.Row{
				tlsUnavailable,
				{
					"Client certificate (local configured leaf)", "Unavailable (not_provided)", "Unavailable (not_provided)",
					"Unavailable (not_provided)", "Unavailable (not_provided)", "-",
				},
				ticketInapplicable,
			},
		},
		{
			name: "tls certificate order and relative states",
			certificates: []certificateValidity{
				{label: "expired", start: now.Add(-2 * time.Hour), end: now.Add(-time.Hour)},
				{label: "future", start: now.Add(time.Hour), end: now.Add(2 * time.Hour)},
			},
			rows: []table.Row{
				{"expired", "2026-11-03 10:00", "2026-11-03 11:00", "2 hours", "Expired 1 hour ago", "tls_certificate"},
				{"future", "2026-11-03 13:00", "2026-11-03 14:00", "Starts in 1 hour", "+2 hours", "tls_certificate"},
				ticketUnavailable,
			},
		},
		{
			name: "unavailable fields ignore retained values",
			metadata: kerberos.TicketMetadata{
				ValidFrom: kerberos.MetadataField[time.Time]{
					Value: now, Reason: kerberos.MetadataOSUnavailable, Provenance: kerberos.MetadataAuthTime,
				},
				EndTime: kerberos.MetadataField[time.Time]{Value: now.Add(time.Hour), Reason: kerberos.MetadataNotRetained},
			},
			rows: []table.Row{
				tlsUnavailable,
				{
					"Kerberos SMTP service ticket", "Unavailable (os_managed_ticket_unavailable)", "Unavailable (not_retained)",
					"Unavailable (os_managed_ticket_unavailable)", "Unavailable (not_retained)", "-",
				},
			},
		},
		{
			name: "available zero timestamps are invalid",
			metadata: kerberos.TicketMetadata{
				ValidFrom: kerberos.MetadataField[time.Time]{Available: true},
				EndTime:   kerberos.MetadataField[time.Time]{Available: true},
			},
			rows: []table.Row{
				tlsUnavailable,
				{
					"Kerberos SMTP service ticket", "Unavailable (invalid timestamp)", "Unavailable (invalid timestamp)",
					"Unavailable (invalid timestamp)", "Unavailable (invalid timestamp)", "-",
				},
			},
		},
		{
			name: "future nanosecond start and exact expiry",
			metadata: kerberos.TicketMetadata{
				Service:   testMetadataField("smtp/explicit", kerberos.MetadataTicket),
				ValidFrom: testMetadataField(now.Add(time.Nanosecond), kerberos.MetadataAuthTime),
				EndTime:   testMetadataField(now, kerberos.MetadataTicket),
			},
			rows: []table.Row{
				tlsUnavailable,
				{
					"Kerberos SMTP service ticket (smtp/explicit)", "2026-11-03 12:00", "2026-11-03 12:00",
					"Starts in 0.0ms", "Expired 0.0ms ago", string(kerberos.MetadataAuthTime),
				},
			},
		},
		{
			name: "fresh start and future nanosecond expiry",
			metadata: kerberos.TicketMetadata{
				ValidFrom: testMetadataField(now, kerberos.MetadataTicket),
				EndTime:   testMetadataField(now.Add(time.Nanosecond), kerberos.MetadataTicket),
			},
			rows: []table.Row{
				tlsUnavailable,
				{"Kerberos SMTP service ticket", "now", "2026-11-03 12:00", "new", "+0.0ms", string(kerberos.MetadataTicket)},
			},
		},
		{
			name: "exact five second start and past nanosecond expiry",
			metadata: kerberos.TicketMetadata{
				ValidFrom: testMetadataField(now.Add(-5*time.Second), kerberos.MetadataNormalizedStart),
				EndTime:   testMetadataField(now.Add(-time.Nanosecond), kerberos.MetadataTicket),
			},
			rows: []table.Row{
				tlsUnavailable,
				{
					"Kerberos SMTP service ticket", "2026-11-03 11:59", "2026-11-03 11:59",
					"5.0s", "Expired 0.0ms ago", string(kerberos.MetadataNormalizedStart),
				},
			},
		},
		{
			name: "date precision at and beyond forty eight hours",
			metadata: kerberos.TicketMetadata{
				ValidFrom: testMetadataField(now.Add(-48*time.Hour), kerberos.MetadataTicket),
				EndTime:   testMetadataField(now.Add(48*time.Hour+time.Nanosecond), kerberos.MetadataTicket),
			},
			rows: []table.Row{
				tlsUnavailable,
				{"Kerberos SMTP service ticket", "2026-11-01 12:00", "2026-11-05", "2 days", "+2 days", string(kerberos.MetadataTicket)},
			},
		},
		{
			name: "sspi validity remains separate",
			metadata: kerberos.TicketMetadata{Context: kerberos.ContextMetadata{
				ValidFrom: testMetadataField(now.Add(-time.Hour), kerberos.MetadataSSPIContext),
				Expires:   testMetadataField(now.Add(3*time.Hour), kerberos.MetadataSSPIContext),
			}},
			rows: []table.Row{
				tlsUnavailable, ticketUnavailable,
				{
					"SSPI security context (not ticket validity)", "2026-11-03 11:00", "2026-11-03 15:00",
					"1 hour", "+3 hours", string(kerberos.MetadataSSPIContext),
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := NewTestReport(io.Discard, false)
			report.snapshotAt = now.In(time.FixedZone("east", 2*60*60))
			report.authentication = AuthenticationResult{Method: tt.method, ClientCertificate: tt.certificate}
			report.tlsValidity, report.ticketMetadata = tt.certificates, tt.metadata
			want := reportTable{
				header:         table.Row{"Object", "Start (UTC)", "End (UTC)", "Age", "Remaining", "Start source"},
				currentDateUTC: "2026-11-03", rows: tt.rows,
				configs: []table.ColumnConfig{
					rightAlignedReportColumn(reportAgeColumn),
					rightAlignedReportColumn(reportExpiryColumn),
				},
			}
			if got := report.validityTable(); !reflect.DeepEqual(got, want) {
				t.Fatalf("validity table:\ngot  %#v\nwant %#v", got, want)
			}
		})
	}
}

func TestSecurityTablesSplitAndWeakestComponent(t *testing.T) {
	now := time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	report := NewTestReport(io.Discard, false)
	report.snapshotAt = now
	state := strongTLSState()
	state.PeerCertificates[0].NotBefore = now.Add(-24 * 24 * time.Hour)
	state.PeerCertificates[0].NotAfter = now.Add(69 * 24 * time.Hour)
	report.TLS(state)
	report.KerberosTicket(testTicketMetadata(now))
	for _, row := range report.tlsDetailsTable().rows {
		if len(row) != 2 {
			t.Fatalf("certificate details have unexpected columns: %v", row)
		}
		for _, forbidden := range []string{"Cipher suite", "Key exchange", "Certificate key", "Valid from", "Valid until"} {
			if row[0] == forbidden {
				t.Fatalf("%s was not split out of certificate details", forbidden)
			}
		}
	}
	crypto := report.cryptoTable()
	for _, source := range []reportTable{crypto, report.validityTable()} {
		html := source.render(reportHTML, false, "")
		for _, config := range source.configs {
			if config.Align == 0 || config.Number == 0 {
				continue
			}
			label, labelOK := source.header[config.Number-1].(string)
			if !labelOK {
				t.Fatalf("security column label has type %T, want string", source.header[config.Number-1])
			}
			want := `text-align:right;padding:8px;border:1px solid #d1d5db;background:#f3f4f6">` + label
			if !strings.Contains(html, want) {
				t.Errorf("security column %q is not right-aligned:\n%s", label, html)
			}
		}
	}
	for label, want := range map[string]string{
		"TLS overall strength":        "~192bit",
		"Kerberos ticket encryption":  "~128bit",
		"Kerberos ticket session key": "~256bit",
		"Kerberos ticket strength":    "~128bit",
		"Overall strength":            "~128bit",
	} {
		if got := securityTableRow(t, crypto, label)[2]; got != want {
			t.Errorf("%s = %v, want %s", label, got, want)
		}
	}
	validity := report.validityTable()
	cert := securityTableRow(t, validity, "TLS certificate 1 (CN=smtp.corp.example)")
	if cert[3] != "24 days" || cert[4] != "+69 days" || cert[5] != "tls_certificate" {
		t.Errorf("certificate relative validity is incorrect: %v", cert)
	}
	ticket := securityTableRow(t, validity, "Kerberos SMTP service ticket (smtp/mailgw.corp.example)")
	if ticket[1] != now.Add(-2*time.Hour).Format("2006-01-02 15:04") ||
		ticket[2] != now.Add(8*time.Hour).Format("2006-01-02 15:04") ||
		ticket[3] != "2 hours" || ticket[4] != "+8 hours" || ticket[5] != string(kerberos.MetadataNormalizedStart) {
		t.Errorf("ticket effective validity/provenance is incorrect: %v", ticket)
	}
	for _, format := range []reportFormat{reportTerminal, reportHTML, reportPlain} {
		result := report.renderTLSDetails(format)
		for _, want := range []string{
			"Cryptography (TLS / Kerberos)", "Validity (TLS certificates / Kerberos)",
			"Kerberos ticket encryption", "Kerberos ticket session key", "+69 days", "+8 hours",
		} {
			if !strings.Contains(result, want) {
				t.Errorf("format=%v: missing %q:\n%s", format, want, result)
			}
		}
	}
}

func TestCertificateChainValidityDeduplicatesAndLimitsStrength(t *testing.T) {
	now := time.Now()
	state := strongTLSState()
	root := &x509.Certificate{
		Subject: pkix.Name{CommonName: "root.corp.example"}, PublicKey: testRSAKey(2048),
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
	}
	state.PeerCertificates = append(state.PeerCertificates, root)
	state.VerifiedChains = [][]*x509.Certificate{{state.PeerCertificates[0], root}}
	report := NewTestReport(io.Discard, false)
	report.TLS(state)
	report.KerberosTicket(testTicketMetadata(now))
	if len(report.tlsValidity) != 2 {
		t.Fatalf("certificate validity duplicated: %v", report.tlsValidity)
	}
	if got := securityTableRow(t, report.cryptoTable(), "Overall strength")[2]; got != "~112bit" {
		t.Errorf("weak chain key not reflected in combined estimate: %v", got)
	}
}

func TestKerberosEnctypeStrengthDoesNotGuess(t *testing.T) {
	for _, test := range []struct {
		id         int32
		bits, want int
		rating     string
	}{
		{17, 128, 128, "~128bit"},
		{18, 256, 256, "~256bit"},
		{19, 128, 128, "~128bit"},
		{20, 256, 256, "~256bit"},
		{23, 128, 0, "Legacy / not rated"},
		{24, 128, 0, "Legacy / not rated"},
		{3, 64, 0, "Legacy / not rated"},
		{16, 192, 0, "Legacy / not rated"},
		{0xffff, 4096, 0, "Unavailable (unsupported enctype 65535)"},
	} {
		bits, rating := enctypeStrength(testEnctype(test.id, test.bits))
		if bits != test.want || rating != test.rating {
			t.Errorf("enctype=%d: got %d %q, want %d %q", test.id, bits, rating, test.want, test.rating)
		}
	}
	unknown := kerberos.EnctypeMetadata{NominalKeyBits: testMetadataField(256, kerberos.MetadataEnctypeRegistry)}
	if bits, _ := enctypeStrength(unknown); bits != 0 {
		t.Fatal("guessed encryption strength from nominal key size without an enctype")
	}
	report := NewTestReport(io.Discard, false)
	report.TLS(strongTLSState())
	metadata := testTicketMetadata(time.Now())
	metadata.SessionKey = testEnctype(testEtypeRC4, 128)
	report.KerberosTicket(metadata)
	if got := securityTableRow(t, report.cryptoTable(), "Overall strength")[2]; got != "Unavailable" {
		t.Fatalf("legacy component received an overall rating: %v", got)
	}
}

func TestSSPIContextIsNotTicketMetadata(t *testing.T) {
	now := time.Now().UTC()
	metadata := kerberos.TicketMetadata{
		TicketEncryption: kerberos.EnctypeMetadata{ID: kerberos.MetadataField[int32]{Reason: kerberos.MetadataOSUnavailable}},
		ValidFrom:        kerberos.MetadataField[time.Time]{Reason: kerberos.MetadataOSUnavailable},
		EndTime:          kerberos.MetadataField[time.Time]{Reason: kerberos.MetadataOSUnavailable},
		Context: kerberos.ContextMetadata{
			ValidFrom:   testMetadataField(now.Add(-time.Hour), kerberos.MetadataSSPIContext),
			Expires:     testMetadataField(now.Add(10*time.Hour), kerberos.MetadataSSPIContext),
			AlgorithmID: testMetadataField(uint32(0x6610), kerberos.MetadataSSPIContext),
			Name:        testMetadataField("AES256", kerberos.MetadataSSPIContext),
			KeyBits:     testMetadataField(256, kerberos.MetadataSSPIContext),
		},
	}
	report := NewTestReport(io.Discard, false)
	report.snapshotAt = now
	report.TLS(strongTLSState())
	report.KerberosTicket(metadata)
	crypto := report.cryptoTable()
	context := securityTableRow(t, crypto, "SSPI context protection")
	protection, protectionOK := context[1].(string)
	strength, strengthOK := context[2].(string)
	if !protectionOK || !strengthOK {
		t.Fatalf("SSPI crypto attributes have types %T and %T, want strings", context[1], context[2])
	}
	if !strings.Contains(protection, "AES256") || !strings.Contains(strength, "not assessed") {
		t.Errorf("SSPI crypto attributes not kept separate: %v", context)
	}
	if securityTableRow(t, crypto, "Overall strength")[2] != "Unavailable" {
		t.Fatal("SSPI context attributes substituted for ticket strength")
	}
	ticket := securityTableRow(t, report.validityTable(), "Kerberos SMTP service ticket")
	if ticket[1] != "Unavailable (os_managed_ticket_unavailable)" || ticket[2] != ticket[1] {
		t.Errorf("SSPI context expiry substituted for ticket expiry: %v", ticket)
	}
	contextValidity := securityTableRow(t, report.validityTable(), "SSPI security context (not ticket validity)")
	if contextValidity[3] != "1 hour" || contextValidity[4] != "+10 hours" {
		t.Errorf("SSPI context lifetime unavailable: %v", contextValidity)
	}
}

func TestValidityFutureExpiredAndUnavailable(t *testing.T) {
	now := time.Now().UTC()
	report := NewTestReport(io.Discard, false)
	report.snapshotAt = now
	report.tlsValidity = []certificateValidity{
		{"Future cert", now.Add(time.Hour), now.Add(2 * time.Hour)},
		{"Expired cert", now.Add(-2 * time.Hour), now.Add(-time.Hour)},
	}
	report.KerberosTicket(kerberos.Ticket{}.Metadata())
	if age := securityTableRow(t, report.validityTable(), "Future cert")[3]; age != "Starts in 1 hour" {
		t.Errorf("future start incorrectly reported: %v", age)
	}
	if remaining := securityTableRow(t, report.validityTable(), "Expired cert")[4]; remaining != "Expired 1 hour ago" {
		t.Errorf("expired end incorrectly reported: %v", remaining)
	}
	ticket := securityTableRow(t, report.validityTable(), "Kerberos SMTP service ticket")
	if ticket[1] != "Unavailable (not_provided)" || ticket[4] != "Unavailable (not_provided)" {
		t.Errorf("missing ticket validity invented: %v", ticket)
	}
	metadata := testTicketMetadata(now)
	metadata.ValidFrom = testMetadataField(now.Add(-2*time.Hour), kerberos.MetadataAuthTime)
	report.KerberosTicket(metadata)
	if source := securityTableRow(t, report.validityTable(), "Kerberos SMTP service ticket (smtp/mailgw.corp.example)")[5]; source != string(kerberos.MetadataAuthTime) {
		t.Errorf("AuthTime fallback provenance not retained: %v", source)
	}
}

var (
	_ kerberos.TicketMetadataProvider = (*adSecurityContext)(nil)
	_ SecurityContext                 = (*adSecurityContext)(nil)
)
