package report

import (
	"io"
	"strconv"
	"testing"
)

func BenchmarkAuthenticationTable(b *testing.B) {
	for _, established := range []bool{false, true} {
		b.Run(strconv.FormatBool(established), func(b *testing.B) {
			report := NewTestReport(io.Discard, false)
			report.authentication.TLSEstablished = established
			report.authentication.ClientCertificateRequested = established
			report.authentication.ClientCertificatePresented = established
			report.authentication.SMTPAuthConfirmed = established
			b.ReportAllocs()
			for b.Loop() {
				if len(report.authenticationTable().rows) == 0 {
					b.Fatal("authentication evidence is empty")
				}
			}
		})
	}
}
