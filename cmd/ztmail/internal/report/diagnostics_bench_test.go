package report

import (
	"fmt"
	"io"
	"testing"

	"github.com/otuschhoff/adbind/ad/dns"
)

func BenchmarkDNSSummary(b *testing.B) {
	for _, verbose := range []bool{false, true} {
		for _, responses := range []int{0, 1, 16, 128} {
			b.Run(fmt.Sprintf("verbose=%t/responses=%d", verbose, responses), func(b *testing.B) {
				event := dnsSummaryFixture()
				event.Responses = make([]dns.SummaryResponse, responses)
				for i := range event.Responses {
					event.Responses[i] = event.Winner
				}
				report := NewTestReport(io.Discard, verbose)
				b.ReportAllocs()
				for b.Loop() {
					report.DNSSummary(event)
				}
				if err := report.OutputError(); err != nil {
					b.Fatal(err)
				}
			})
		}
	}
}
