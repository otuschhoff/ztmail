package mail

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"

	"github.com/otuschhoff/adbind/ad/adtls"
)

func publicKeyStrength(key any) (string, int) {
	return adtls.PublicKeyStrength(key)
}

func signatureStrength(algorithm x509.SignatureAlgorithm) int {
	return adtls.SignatureStrength(algorithm)
}

func keyExchangeStrength(state tls.ConnectionState) (string, int) {
	return adtls.KeyExchangeStrength(state)
}

func cipherStrength(suite uint16) int {
	return adtls.CipherStrength(suite)
}

func overallTLSStrength(state tls.ConnectionState) (int, string) {
	if state.Version != tls.VersionTLS12 && state.Version != tls.VersionTLS13 {
		return 0, "TLS version unavailable or unsupported"
	}
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return 0, "Verified certificate chain unavailable"
	}
	assessment := adtls.AssessTLSStrength(state)
	return assessment.OverallBits, assessment.UnavailableReason
}

func verifiedChainBits(state tls.ConnectionState, assessment adtls.TLSStrengthAssessment) int {
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || assessment.CertificateKeyBits == 0 {
		return 0
	}
	chain := assessment.CertificateKeyBits
	if assessment.CertificateSigBits > 0 {
		chain = min(chain, assessment.CertificateSigBits)
	}
	return chain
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
	rows := []table.Row{
		{"TLS version", tls.VersionName(state.Version)},
	}
	cryptoRows := []table.Row{
		{"Cipher suite", tls.CipherSuiteName(state.CipherSuite), equivalentStrength(cipherStrength(state.CipherSuite))},
	}
	exchange, bits := keyExchangeStrength(state)
	cryptoRows = append(cryptoRows, table.Row{"Key exchange", exchange, equivalentStrength(bits)})
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		key, bits := publicKeyStrength(cert.PublicKey)
		names := append([]string(nil), cert.DNSNames...)
		for _, address := range cert.IPAddresses {
			names = append(names, address.String())
		}
		rows = append(rows,
			table.Row{"Subject", cert.Subject.String()},
			table.Row{"Issuer", cert.Issuer.String()},
			table.Row{"Subject alternative names", strings.Join(names, ", ")},
		)
		cryptoRows = append(cryptoRows,
			table.Row{"Certificate key", key, equivalentStrength(bits)},
			table.Row{"Certificate signature", cert.SignatureAlgorithm.String(), "-"},
		)
	} else {
		rows = append(rows, table.Row{"Certificate", reportUnavailable})
	}
	assessment := adtls.AssessTLSStrength(state)
	chain := verifiedChainBits(state, assessment)
	cryptoRows = append(
		cryptoRows,
		table.Row{
			"Verified certificate chain",
			"Weakest verified certificate key/signature",
			equivalentStrength(chain),
		},
	)
	overall, reason := overallTLSStrength(state)
	cryptoRows = append(
		cryptoRows,
		table.Row{"TLS overall strength", "Weakest observable TLS component", equivalentStrength(overall)},
	)
	if reason != "" {
		cryptoRows = append(cryptoRows, table.Row{"TLS estimate limitation", reason, "-"})
	}
	validity := tlsCertificateValidity(state)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tlsDetails = rows
	r.tlsCrypto = cryptoRows
	r.tlsValidity = validity
	r.tlsStrength, r.tlsStrengthReason = overall, reason
	r.values["Transport security"] = tlsTransportSummary(state, now)
}

func tlsCertificateValidity(state tls.ConnectionState) []certificateValidity {
	var certificates []*x509.Certificate
	addCertificate := func(cert *x509.Certificate) {
		for _, previous := range certificates {
			if cert == previous || (len(cert.Raw) > 0 && cert.Equal(previous)) {
				return
			}
		}
		certificates = append(certificates, cert)
	}
	for _, cert := range state.PeerCertificates {
		addCertificate(cert)
	}
	for _, chain := range state.VerifiedChains {
		for _, cert := range chain {
			addCertificate(cert)
		}
	}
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
		rows = []table.Row{{"Status", status}}
	}
	return reportTable{
		header: table.Row{reportProperty, "Details"},
		rows:   rows, configs: []table.ColumnConfig{
			reportColumn(reportDetailColumn, reportDetailWidth),
		},

		currentDateUTC: "",
	}
}

func (r *TestReport) renderTLSDetails(format reportFormat) string {
	return r.renderTLSDetailsTables(format, reportTables{
		tls: r.tlsDetailsTable(), authentication: r.authenticationTable(),
		crypto: r.cryptoTable(), validity: r.validityTable(),

		summary: reportTable{
			header:         nil,
			rows:           nil,
			configs:        nil,
			currentDateUTC: "",
		},
		issues: reportTable{
			header:         nil,
			rows:           nil,
			configs:        nil,
			currentDateUTC: "",
		},
		runtime: reportTable{
			header:         nil,
			rows:           nil,
			configs:        nil,
			currentDateUTC: "",
		},
		dcs: reportTable{
			header:         nil,
			rows:           nil,
			configs:        nil,
			currentDateUTC: "",
		},
		timings: reportTable{
			header:         nil,
			rows:           nil,
			configs:        nil,
			currentDateUTC: "",
		},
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
