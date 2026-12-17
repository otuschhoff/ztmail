package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	netmail "net/mail"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/tblx"
	"github.com/otuschhoff/ztmail/client"
)

func TestAuthenticationTrustWordingMatrix(t *testing.T) {
	tests := []struct {
		name                   string
		passed, issuer, expiry bool
		want                   string
	}{
		{name: "not passed", want: "Not established / policy not passed"},
		{name: "not passed with issuer exception", issuer: true, want: "Not established / policy not passed"},
		{name: "not passed with expiry exception", expiry: true, want: "Not established / policy not passed"},
		{name: "not passed with both exceptions", issuer: true, expiry: true, want: "Not established / policy not passed"},
		{name: "passed", passed: true, want: "Policy passed; trusted issuer"},
		{
			name: "passed with issuer exception", passed: true, issuer: true,
			want: "Policy passed under explicit issuer exception; untrusted anchor (not issuer-verified)",
		},
		{
			name: "passed with expiry exception", passed: true, expiry: true,
			want: "Policy passed; trusted issuer; leaf expiry waived",
		},
		{
			name: "passed with both exceptions", passed: true, issuer: true, expiry: true,
			want: "Policy passed under explicit issuer exception; untrusted anchor (not issuer-verified); leaf expiry waived",
		},
	}
	for _, method := range []AuthMode{AuthGSSAPI, AuthMTLS, AuthMTLSExternal} {
		t.Run(string(method), func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					for flags := range 16 {
						t.Run(fmt.Sprintf("flags-%04b", flags), func(t *testing.T) {
							policy := ServerVerificationInfo{
								RootMode: RootsReplace, AnchorSHA256: "anchor<&>",
								PolicyPassed: tt.passed, IssuerExceptionUsed: tt.issuer, ExpiryExceptionUsed: tt.expiry,
								Trusted: flags&1 != 0, AllowConfigured: flags&2 != 0,
								DenyConfigured: flags&4 != 0, IssuerExceptionConfigured: flags&8 != 0,
								ExpiryGrace: 48 * time.Hour, ExpiredLeafAge: time.Hour,
							}
							auth := AuthenticationResult{
								Method: method, TLSEstablished: true,
								ClientCertificateRequested: true, ServerVerification: policy,
							}
							report := NewTestReport(io.Discard, false)
							report.snapshotAt, report.color = fixtureEpoch, true
							report.EnableDebug()
							report.authentication = auth
							got := report.authenticationTable()
							want := reportTable{
								header: tblx.Row{"Property", "Details"},
								configs: []reportColumnConfig{
									reportColumn(reportDetailColumn, reportDetailWidth),
								},
								rows: []tblx.Row{
									{"Authentication method", string(method)},
									{"TLS established", "true"},
									{"Client certificate requested", "true"},
									{"Client certificate presented", "false"},
									{"SMTP AUTH confirmed", "false"},
									{"Server root mode", string(RootsReplace)},
									{"Server trust anchor SHA256", "anchor<&>"},
									{"Server verification", tt.want},
									{"CA policy", fmt.Sprintf("allow configured=%t; deny configured=%t; policy passed=%t",
										policy.AllowConfigured, policy.DenyConfigured, tt.passed)},
									{
										"Configured insecure options",
										fmt.Sprintf("expiry grace=48h0m0s; unverifiable issuer=%t", policy.IssuerExceptionConfigured),
									},
									{"Used verification exceptions", fmt.Sprintf("expired leaf=%t; expiry age=1h0m0s; untrusted issuer=%t",
										tt.expiry, tt.issuer)},
								},
							}
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("authentication table mismatch: rows=%v, want %v", got.rows, want.rows)
							}
							var fingerprints [4][sha256.Size]byte
							for i, format := range []reportFormat{reportPlain, reportHTML, reportTerminal} {
								actual := report.renderAuthenticationTable(format, got)
								expected := report.renderAuthenticationTable(format, want)
								if actual != expected {
									t.Fatalf("authentication renderer %v differs from characterized table:\n%s", format, actual)
								}
								fingerprints[i] = sha256.Sum256([]byte(actual))
							}
							data, err := report.jsonSnapshotTables(reportTables{authentication: got})
							if err != nil {
								t.Fatal(err)
							}
							var snapshot jsonTestReport
							if err := json.Unmarshal(data, &snapshot); err != nil {
								t.Fatal(err)
							}
							if !reflect.DeepEqual(snapshot.Authentication, auth) {
								t.Fatal("JSON authentication observations differ from the captured input")
							}
							found := false
							for _, item := range snapshot.Tables {
								if item.ID == "authentication" {
									found = true
									if len(item.Rows) != len(want.rows) ||
										!reflect.DeepEqual(item.Rows[7], []string{"Server verification", tt.want}) {
										t.Fatalf("JSON trust wording differs from raw table: %v", item.Rows)
									}
								}
							}
							if !found {
								t.Fatal("JSON omitted the authentication table")
							}
							if !reflect.DeepEqual(report.authentication, auth) {
								t.Fatal("report rendering mutated authentication observations")
							}
							fingerprints[3] = sha256.Sum256(data)
							t.Logf("report fingerprints: %x", fingerprints)
						})
					}
				})
			}
		})
	}
}

func TestAuthenticationBooleanText(t *testing.T) {
	for _, established := range []bool{false, true} {
		t.Run(strconv.FormatBool(established), func(t *testing.T) {
			report := NewTestReport(io.Discard, false)
			report.authentication.TLSEstablished = established
			report.authentication.ClientCertificateRequested = established
			report.authentication.ClientCertificatePresented = established
			report.authentication.SMTPAuthConfirmed = established
			rows := report.authenticationTable().rows
			for i, key := range []string{
				"TLS established", "Client certificate requested", "Client certificate presented", "SMTP AUTH confirmed",
			} {
				want := "false"
				if established {
					want = "true"
				}
				if rows[i+1][0] != key || rows[i+1][1] != want {
					t.Fatalf("authentication row %d=%v, want %q=%q", i+1, rows[i+1], key, want)
				}
			}
		})
	}
}

func TestCertificateTestmailEvidenceSnapshot(t *testing.T) {
	for _, method := range []AuthMode{AuthMTLS, AuthMTLSExternal} {
		t.Run(string(method), func(t *testing.T) {
			fixture := newCertificateSMTPFixture(t)
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer closeMailTest(t, listener)
			wire := make(chan smtpResult, 1)
			go func() {
				conn, acceptErr := listener.Accept()
				if acceptErr != nil {
					wire <- smtpResult{err: acceptErr}
					return
				}
				wire <- serveCertificateSMTP(conn, fixture, true, true, false)
			}()
			report := NewTestReport(io.Discard, false)
			report.EnableDebug()
			report.EnableTestMail()
			err = client.Deliver(context.Background(), client.Config{
				Relay: "relay.example.test", Hello: "host.example.test",
				Port: smtpTCPPort(t, listener), Timeout: 3 * time.Second, TLSMode: "implicit",
				Auth: method, ClientCertificate: fixture.client, ServerTrust: client.ServerTrust{Mode: RootsReplace, Certificates: [][]byte{fixture.ca.Raw}},
				From: "sender@example.test", TestMail: true, Report: report,
			},
				[]string{"recipient@example.test"}, nil, certificateResolver{netip.MustParseAddr("127.0.0.1")}, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			peer := <-wire
			if peer.err != nil {
				t.Fatal(peer.err)
			}
			message, err := netmail.ReadMessage(strings.NewReader(peer.message))
			if err != nil {
				t.Fatal(err)
			}
			bodies, rawJSON := testmailContents(t, message)
			var snapshot jsonTestReport
			if err := json.Unmarshal(rawJSON, &snapshot); err != nil {
				t.Fatal(err)
			}
			auth := snapshot.Authentication
			if snapshot.SchemaVersion != 2 || snapshot.SnapshotPhase != "after_transport_authentication_before_data" ||
				auth.Method != method || !auth.TLSEstablished || !auth.ClientCertificatePresented ||
				!auth.ClientCertificateRequested || auth.SMTPAuthConfirmed != (method == AuthMTLSExternal) ||
				auth.ClientCertificate == nil || !auth.ServerVerification.PolicyPassed || !auth.ServerVerification.Trusted {
				t.Fatalf("snapshot lacks actual pre-DATA evidence: %+v", snapshot)
			}
			for _, body := range bodies {
				for _, expected := range []string{"Client certificate", "Not applicable", "client_certificate_local", "no SMTP AUTH confirmation"} {
					if !strings.Contains(body, expected) {
						t.Errorf("missing %q in %s report", expected, method)
					}
				}
				if strings.Contains(body, "Kerberos ticket strength") || strings.Contains(body, "-----BEGIN") {
					t.Fatal("mTLS report invented Kerberos strength or exposed certificate material")
				}
			}
			for _, token := range []string{"\x1b[", "<code", "<span", "PRIVATE KEY", "accepted;"} {
				if bytes.Contains(rawJSON, []byte(token)) {
					t.Fatalf("JSON contains styling/private material/post-DATA result %q", token)
				}
			}
			if !strings.Contains(bodies["text/html"], "<code") ||
				!strings.Contains(bodies["text/plain"], "not proof of relay-side certificate verification") {
				t.Fatal("lost technical styling or client evidence provenance")
			}
		})
	}
}

func TestCertificateReportTrustExceptionsAndEscaping(t *testing.T) {
	for _, issuerException := range []bool{false, true} {
		report := NewTestReport(io.Discard, false)
		report.AuthenticationMethod(AuthMTLS)
		report.EnableDebug()
		report.color = true
		now := time.Now().UTC()
		report.snapshotAt = now
		cert := CertificateInfo{
			Subject: `CN=<unsafe&client>`, Issuer: "CN=Issuer", SHA256: "safe-fingerprint",
			NotBefore: now.Add(-4 * time.Second), NotAfter: now.Add(72 * time.Hour),
			PublicKey: "ECDSA P-256 (256-bit)", ClassicalKeyStrength: 128,
		}
		report.AuthenticationResult(AuthenticationResult{
			Method: AuthMTLS, TLSEstablished: true,
			ClientCertificateRequested: true, ClientCertificatePresented: true, ClientCertificate: &cert,
			ServerVerification: ServerVerificationInfo{
				RootMode: RootsReplace, AnchorSHA256: "anchor",
				Trusted: !issuerException, PolicyPassed: true, AllowConfigured: true, DenyConfigured: true,
				ExpiryGrace: 168 * time.Hour, ExpiryExceptionUsed: true,
				IssuerExceptionConfigured: issuerException, IssuerExceptionUsed: issuerException,
			},
		})
		cert.Subject = "must not alias report"
		html := report.renderFormat(reportHTML)
		plain := report.renderFormat(reportPlain)
		terminal := report.renderFormat(reportTerminal)
		for _, expected := range []string{"not strict verification", "not independently confirmed", "client_certificate_local"} {
			if !strings.Contains(plain, expected) || !strings.Contains(html, expected) {
				t.Fatalf("surfaces disagree about exception/authentication: missing %q", expected)
			}
			if !strings.Contains(terminal, "WARNING:") || !strings.Contains(terminal, "no SMTP AUTH") ||
				!strings.Contains(terminal, "client_certificate_local") {
				t.Fatal("terminal omitted method/trust/provenance evidence")
			}
		}
		if !strings.Contains(html, "&lt;unsafe&amp;client&gt;") || strings.Contains(html, "<unsafe&client>") ||
			strings.Contains(html, "must not alias report") || !strings.Contains(html, "color:#a16207") {
			t.Fatal("lost escaped monospace identity, warning colour, or independent metadata ownership")
		}
		if issuerException && (!strings.Contains(plain, "untrusted anchor (not issuer-verified)") ||
			strings.Contains(plain, "Policy passed; trusted issuer")) {
			t.Fatal("issuer exception was mislabelled as trusted verification")
		}
		if !strings.Contains(plain, "Age: new") || !strings.Contains(plain, "Start (UTC): now") ||
			strings.Contains(plain, "\x1b[") || strings.Contains(plain, "<code") {
			t.Fatal("client validity bypassed shared fresh-age/raw-output policy")
		}
	}
}
