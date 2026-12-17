package mail

import (
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/adtls"
	"github.com/otuschhoff/tblx"
)

func overallTLSStrength(state tls.ConnectionState) (int, string) {
	if state.Version != tls.VersionTLS12 && state.Version != tls.VersionTLS13 {
		return 0, "TLS version unavailable or unsupported"
	}
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return 0, "Verified certificate chain unavailable"
	}
	return assessTLSOverall(state, adtls.AssessTLSStrength(state))
}

func assessTLSOverall(state tls.ConnectionState, assessment adtls.TLSStrengthAssessment) (int, string) {
	if state.Version != tls.VersionTLS12 && state.Version != tls.VersionTLS13 {
		return 0, "TLS version unavailable or unsupported"
	}
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return 0, "Verified certificate chain unavailable"
	}
	return assessment.OverallBits, assessment.UnavailableReason
}

func equivalentStrength(bits int) string {
	if bits == 0 {
		return reportUnavailable
	}
	return fmt.Sprintf("~%dbit", bits)
}

// TLS records negotiated transport and peer-certificate observations, separating
// validity and estimated classical strength from SMTP authentication or delivery.
func (r *TestReport) TLS(state tls.ConnectionState) {
	if r == nil {
		return
	}
	now := time.Now()
	rows := []tblx.Row{
		{"TLS version", tls.VersionName(state.Version)},
	}
	cryptoRows := []tblx.Row{
		{"Cipher suite", tls.CipherSuiteName(state.CipherSuite), equivalentStrength(adtls.CipherStrength(state.CipherSuite))},
	}
	exchange, bits := adtls.KeyExchangeStrength(state)
	cryptoRows = append(cryptoRows, tblx.Row{"Key exchange", exchange, equivalentStrength(bits)})
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		key, bits := adtls.PublicKeyStrength(cert.PublicKey)
		names := append([]string(nil), cert.DNSNames...)
		for _, address := range cert.IPAddresses {
			names = append(names, address.String())
		}
		rows = append(rows,
			tblx.Row{"Subject", cert.Subject.String()},
			tblx.Row{"Issuer", cert.Issuer.String()},
			tblx.Row{"Subject alternative names", strings.Join(names, ", ")},
		)
		cryptoRows = append(cryptoRows,
			tblx.Row{"Certificate key", key, equivalentStrength(bits)},
			tblx.Row{"Certificate signature", cert.SignatureAlgorithm.String(), "-"},
		)
	} else {
		rows = append(rows, tblx.Row{"Certificate", reportUnavailable})
	}
	assessment := adtls.AssessTLSStrength(state)
	cryptoRows = append(
		cryptoRows,
		tblx.Row{
			"Verified certificate chain",
			"Weakest verified certificate key/signature",
			equivalentStrength(assessment.VerifiedChainBits),
		},
	)
	overall, reason := assessTLSOverall(state, assessment)
	cryptoRows = append(
		cryptoRows,
		tblx.Row{"TLS overall strength", "Weakest observable TLS component", equivalentStrength(overall)},
	)
	if reason != "" {
		cryptoRows = append(cryptoRows, tblx.Row{"TLS estimate limitation", reason, "-"})
	}
	validity := tlsCertificateValidity(state)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tlsDetails = rows
	r.tlsCrypto = cryptoRows
	r.tlsValidity = validity
	r.tlsStrength, r.tlsStrengthReason = overall, reason
	r.values["Transport security"] = formatTLSTransportSummary(state, now, overall)
}

func tlsCertificateValidity(state tls.ConnectionState) []certificateValidity {
	certificates := adtls.ChainCertificates(state)
	validity := make([]certificateValidity, len(certificates))
	for i, cert := range certificates {
		label := fmt.Sprintf("TLS certificate %d", i+1)
		if cert.Subject.CommonName != "" {
			label += " (CN=" + cert.Subject.CommonName + ")"
		}
		validity[i] = certificateValidity{label, cert.NotBefore, cert.NotAfter}
	}
	return validity
}

func (r *TestReport) tlsDetailsTable() reportTable {
	rows := r.tlsDetails
	if len(rows) == 0 {
		status := r.values["Transport security"]
		if status == "" {
			status = "TLS not established / unavailable"
		}
		rows = []tblx.Row{{"Status", status}}
	}
	return reportTable{
		header: tblx.Row{reportProperty, "Details"},
		rows:   rows,
		configs: []reportColumnConfig{
			reportColumn(reportDetailColumn, reportDetailWidth),
		},
	}
}

func (r *TestReport) renderTLSDetails(format reportFormat) string {
	return r.renderTLSDetailsTables(format, reportTables{
		tls:            r.tlsDetailsTable(),
		authentication: r.authenticationTable(),
		crypto:         r.cryptoTable(),
		validity:       r.validityTable(),
	})
}

func (r *TestReport) renderTLSDetailsTables(format reportFormat, tables reportTables) string {
	t := tables.tls
	if format == reportPlain {
		t.header = nil
	}
	return reportNote(format, "Server TLS certificate / connection") + "\n" +
		t.render(format, r.color, r.values["AD domain"]) + "\n" +
		r.renderAuthenticationTable(format, tables.authentication) + "\n" +
		r.renderCryptoTable(format, tables.crypto) + "\n" + r.renderValidityTable(format, tables.validity)
}
