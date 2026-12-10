package mail

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"
)

const (
	// NIST SP 800-57 Part 1 Rev. 5 classical security strength tiers (in bits).
	nistStrength80  = 80
	nistStrength112 = 112
	nistStrength128 = 128
	nistStrength192 = 192
	nistStrength256 = 256

	rsaBits1024  = 1024
	rsaBits2048  = 2048
	rsaBits3072  = 3072
	rsaBits7680  = 7680
	rsaBits15360 = 15360

	ecdsaBits224 = 224
	ecdsaBits256 = 256
	ecdsaBits384 = 384
	ecdsaBits521 = 521
)

func rsaBitStrength(bits int) int {
	// NIST SP 800-57 Part 1 Rev. 5, Table 2; round down between tiers.
	switch {
	case bits >= rsaBits15360:
		return nistStrength256
	case bits >= rsaBits7680:
		return nistStrength192
	case bits >= rsaBits3072:
		return nistStrength128
	case bits >= rsaBits2048:
		return nistStrength112
	case bits >= rsaBits1024:
		return nistStrength80
	default:
		return 0
	}
}

func ecdsaBitStrength(bits int) int {
	switch bits {
	case ecdsaBits224:
		return nistStrength112
	case ecdsaBits256:
		return nistStrength128
	case ecdsaBits384:
		return nistStrength192
	case ecdsaBits521:
		return nistStrength256
	default:
		return 0
	}
}

func publicKeyStrength(key any) (string, int) {
	switch key := key.(type) {
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return "RSA key unavailable", 0
		}
		bits := key.N.BitLen()
		return fmt.Sprintf("RSA %d-bit", bits), rsaBitStrength(bits)
	case *ecdsa.PublicKey:
		if key == nil || key.Curve == nil {
			return "ECDSA key unavailable", 0
		}
		params := key.Params()
		return fmt.Sprintf("ECDSA %s (%d-bit)", params.Name, params.BitSize), ecdsaBitStrength(params.BitSize)
	case ed25519.PublicKey:
		if len(key) == ed25519.PublicKeySize {
			return "Ed25519 (256-bit)", nistStrength128
		}
		return "Ed25519 key unavailable", 0
	default:
		return fmt.Sprintf("Unsupported public key (%T)", key), 0
	}
}

func signatureStrength(algorithm x509.SignatureAlgorithm) int {
	switch algorithm {
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256:
		return nistStrength128
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		return nistStrength192
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		return nistStrength256
	case x509.PureEd25519:
		return nistStrength128
	case x509.UnknownSignatureAlgorithm, x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA,
		x509.DSAWithSHA1, x509.DSAWithSHA256, x509.ECDSAWithSHA1:
		return 0
	default:
		return 0
	}
}

func keyExchangeStrength(state tls.ConnectionState) (string, int) {
	switch state.CurveID {
	case tls.CurveP256, tls.X25519:
		return state.CurveID.String(), nistStrength128
	case tls.CurveP384:
		return state.CurveID.String(), nistStrength192
	case tls.CurveP521:
		return state.CurveID.String(), nistStrength256
	case tls.X25519MLKEM768:
		return state.CurveID.String() + " (classical X25519 component only)", nistStrength128
	case tls.SecP256r1MLKEM768:
		return state.CurveID.String() + " (classical P-256 component only)", nistStrength128
	case tls.SecP384r1MLKEM1024:
		return state.CurveID.String() + " (classical P-384 component only)", nistStrength192
	case 0:
		if state.Version == tls.VersionTLS12 &&
			strings.HasPrefix(tls.CipherSuiteName(state.CipherSuite), "TLS_RSA_WITH_") &&
			len(state.PeerCertificates) > 0 {
			key, strength := publicKeyStrength(state.PeerCertificates[0].PublicKey)
			return "RSA key transport / " + key, strength
		}
		return reportUnavailable, 0
	default:
		return state.CurveID.String() + " (unsupported strength)", 0
	}
}

func cipherStrength(suite uint16) int {
	name := tls.CipherSuiteName(suite)
	switch {
	case strings.Contains(name, "_AES_128_"):
		return nistStrength128
	case strings.Contains(name, "_AES_256_"), strings.Contains(name, "_CHACHA20_POLY1305_"):
		return nistStrength256
	default:
		return 0
	}
}

func overallTLSStrength(state tls.ConnectionState) (int, string) {
	if state.Version != tls.VersionTLS12 && state.Version != tls.VersionTLS13 {
		return 0, "TLS version unavailable or unsupported"
	}
	strength := cipherStrength(state.CipherSuite)
	if strength == 0 {
		return 0, "Cipher strength unavailable or unsupported"
	}
	_, exchange := keyExchangeStrength(state)
	if exchange == 0 {
		return 0, "Key exchange strength unavailable or unsupported"
	}
	strength = min(strength, exchange)
	certificate, reason := verifiedCertificateStrength(state)
	if reason != "" {
		return 0, reason
	}
	return min(strength, certificate), ""
}

func verifiedCertificateStrength(state tls.ConnectionState) (int, string) {
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return 0, "Verified certificate chain unavailable"
	}
	_, leaf := publicKeyStrength(state.PeerCertificates[0].PublicKey)
	if leaf == 0 {
		return 0, "Leaf certificate key strength unavailable or unsupported"
	}
	strength := leaf
	for _, chain := range state.VerifiedChains {
		var reason string
		strength, reason = verifiedChainStrength(chain, strength)
		if reason != "" {
			return 0, reason
		}
	}
	return strength, ""
}

func verifiedChainStrength(chain []*x509.Certificate, strength int) (int, string) {
	if len(chain) == 0 {
		return 0, "Verified certificate chain unavailable"
	}
	for i, cert := range chain {
		_, key := publicKeyStrength(cert.PublicKey)
		if key == 0 {
			return 0, "Certificate chain key strength unavailable or unsupported"
		}
		strength = min(strength, key)
		// A trust anchor's self-signature is not part of path validation.
		if i < len(chain)-1 {
			signature := signatureStrength(cert.SignatureAlgorithm)
			if signature == 0 {
				return 0, "Certificate chain signature strength unavailable or unsupported"
			}
			strength = min(strength, signature)
		}
	}
	return strength, ""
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
	chain, _ := verifiedCertificateStrength(state)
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
