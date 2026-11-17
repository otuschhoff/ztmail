package mail

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/mail"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func testRSAKey(bits int) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
}

func TestSignatureStrengthKnownAndUnknownAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		algorithm x509.SignatureAlgorithm
		want      int
	}{
		{x509.UnknownSignatureAlgorithm, 0},
		{x509.MD2WithRSA, 0},
		{x509.MD5WithRSA, 0},
		{x509.SHA1WithRSA, 0},
		{x509.DSAWithSHA1, 0},
		{x509.DSAWithSHA256, 0},
		{x509.ECDSAWithSHA1, 0},
		{x509.SHA256WithRSA, 128},
		{x509.SHA256WithRSAPSS, 128},
		{x509.ECDSAWithSHA256, 128},
		{x509.SHA384WithRSA, 192},
		{x509.SHA384WithRSAPSS, 192},
		{x509.ECDSAWithSHA384, 192},
		{x509.SHA512WithRSA, 256},
		{x509.SHA512WithRSAPSS, 256},
		{x509.ECDSAWithSHA512, 256},
		{x509.PureEd25519, 128},
		{x509.SignatureAlgorithm(-1), 0},
	} {
		t.Run(tc.algorithm.String(), func(t *testing.T) {
			if got := signatureStrength(tc.algorithm); got != tc.want {
				t.Fatalf("signature strength=%d, want %d", got, tc.want)
			}
		})
	}
}

func TestPublicKeyEquivalentStrength(t *testing.T) {
	for _, tc := range []struct{ size, want int }{
		{512, 0},
		{1024, 80},
		{2047, 80},
		{2048, 112},
		{3071, 112},
		{3072, 128},
		{4096, 128},
		{7680, 192},
		{15360, 256},
	} {
		if _, got := publicKeyStrength(testRSAKey(tc.size)); got != tc.want {
			t.Errorf("RSA %d: got %d, want %d", tc.size, got, tc.want)
		}
	}
	for _, tc := range []struct {
		key  any
		want int
	}{
		{&ecdsa.PublicKey{Curve: elliptic.P224()}, 112},
		{&ecdsa.PublicKey{Curve: elliptic.P256()}, 128},
		{&ecdsa.PublicKey{Curve: elliptic.P384()}, 192},
		{&ecdsa.PublicKey{Curve: elliptic.P521()}, 256},
		{ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)), 128},
		{ed25519.PublicKey{}, 0},
		{&rsa.PublicKey{}, 0},
		{nil, 0},
	} {
		if _, got := publicKeyStrength(tc.key); got != tc.want {
			t.Errorf("key %T: got %d, want %d", tc.key, got, tc.want)
		}
	}
}

func TestPublicKeyStrengthUnavailableECDSA(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  *ecdsa.PublicKey
	}{
		{name: "typed nil", key: nil},
		{name: "missing curve", key: &ecdsa.PublicKey{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			label, bits := publicKeyStrength(tc.key)
			if label != "ECDSA key unavailable" || bits != 0 {
				t.Fatalf("public key strength = %q, %d; want unavailable ECDSA key, 0", label, bits)
			}
		})
	}
}

func strongTLSState() tls.ConnectionState {
	cert := &x509.Certificate{
		PublicKey:          &ecdsa.PublicKey{Curve: elliptic.P384()},
		SignatureAlgorithm: x509.ECDSAWithSHA384,
		Subject:            pkix.Name{CommonName: "smtp.corp.example"}, NotAfter: time.Now().Add(24 * time.Hour),
	}
	return tls.ConnectionState{
		Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384,
		CurveID: tls.CurveP384, PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains: [][]*x509.Certificate{{cert}},
	}
}

func TestOverallTLSStrengthUsesWeakestObservableComponent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*tls.ConnectionState)
		want   int
	}{
		{"strong", func(*tls.ConnectionState) {}, 192},
		{"RSA2048", func(s *tls.ConnectionState) { s.PeerCertificates[0].PublicKey = testRSAKey(2048) }, 112},
		{"cipher", func(s *tls.ConnectionState) { s.CipherSuite = tls.TLS_AES_128_GCM_SHA256 }, 128},
		{"exchange", func(s *tls.ConnectionState) { s.CurveID = tls.X25519 }, 128},
		{"hybrid", func(s *tls.ConnectionState) { s.CurveID = tls.X25519MLKEM768 }, 128},
		{"hybridP256", func(s *tls.ConnectionState) { s.CurveID = tls.SecP256r1MLKEM768 }, 128},
		{"hybridP384", func(s *tls.ConnectionState) { s.CurveID = tls.SecP384r1MLKEM1024 }, 192},
		{"unknownExchange", func(s *tls.ConnectionState) { s.CurveID = 0xffff }, 0},
		{"missingExchange", func(s *tls.ConnectionState) { s.CurveID = 0 }, 0},
		{"unknownCipher", func(s *tls.ConnectionState) { s.CipherSuite = 0xffff }, 0},
		{"missingChain", func(s *tls.ConnectionState) { s.VerifiedChains = nil }, 0},
		{"missingCertificate", func(s *tls.ConnectionState) { s.PeerCertificates = nil }, 0},
		{"unknownKey", func(s *tls.ConnectionState) { s.PeerCertificates[0].PublicKey = nil }, 0},
		{"chainKey", func(s *tls.ConnectionState) {
			root := &x509.Certificate{PublicKey: testRSAKey(2048)}
			s.VerifiedChains = [][]*x509.Certificate{{s.PeerCertificates[0], root}}
		}, 112},
		{"chainSignature", func(s *tls.ConnectionState) {
			s.PeerCertificates[0].SignatureAlgorithm = x509.ECDSAWithSHA256
			s.VerifiedChains = [][]*x509.Certificate{{s.PeerCertificates[0], {PublicKey: testRSAKey(15360)}}}
		}, 128},
		{"unknownSignature", func(s *tls.ConnectionState) {
			s.PeerCertificates[0].SignatureAlgorithm = x509.SHA1WithRSA
			s.VerifiedChains = [][]*x509.Certificate{{s.PeerCertificates[0], {PublicKey: testRSAKey(3072)}}}
		}, 0},
		{"trustAnchorSignatureIgnored", func(s *tls.ConnectionState) {
			s.PeerCertificates[0].SignatureAlgorithm = x509.SHA1WithRSA
		}, 192},
		{"RSAKeyTransport", func(s *tls.ConnectionState) {
			s.Version, s.CipherSuite, s.CurveID = tls.VersionTLS12, tls.TLS_RSA_WITH_AES_256_GCM_SHA384, 0
			s.PeerCertificates[0].PublicKey = testRSAKey(2048)
		}, 112},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := strongTLSState()
			tc.change(&state)
			got, reason := overallTLSStrength(state)
			if got != tc.want || (reason != "") != (tc.want == 0) {
				t.Fatalf("got %d (%s), want %d", got, reason, tc.want)
			}
		})
	}
}

func TestVerifiedCertificateStrengthBoundaries(t *testing.T) {
	leaf := &x509.Certificate{PublicKey: testRSAKey(15360), SignatureAlgorithm: x509.SHA512WithRSA}
	medium := &x509.Certificate{PublicKey: testRSAKey(7680), SignatureAlgorithm: x509.SHA384WithRSA}
	weakKey := &x509.Certificate{PublicKey: testRSAKey(2048), SignatureAlgorithm: x509.SHA512WithRSA}
	weakSignature := &x509.Certificate{PublicKey: testRSAKey(15360), SignatureAlgorithm: x509.SHA256WithRSA}
	unknownKey := &x509.Certificate{PublicKey: nil, SignatureAlgorithm: x509.SHA512WithRSA}
	unknownSignature := &x509.Certificate{PublicKey: testRSAKey(15360), SignatureAlgorithm: x509.UnknownSignatureAlgorithm}
	unknownBoth := &x509.Certificate{PublicKey: nil, SignatureAlgorithm: x509.UnknownSignatureAlgorithm}
	typedNilKey := &x509.Certificate{PublicKey: (*rsa.PublicKey)(nil)}
	root := &x509.Certificate{PublicKey: testRSAKey(15360), SignatureAlgorithm: x509.SHA1WithRSA}

	for _, tc := range []struct {
		name   string
		peers  []*x509.Certificate
		chains [][]*x509.Certificate
		want   int
		reason string
	}{
		{
			name:   "nil peer certificates",
			chains: [][]*x509.Certificate{{leaf, root}},
			reason: "Verified certificate chain unavailable",
		},
		{
			name:   "empty peer certificates",
			peers:  []*x509.Certificate{},
			chains: [][]*x509.Certificate{{leaf, root}},
			reason: "Verified certificate chain unavailable",
		},
		{
			name:   "nil verified chains",
			peers:  []*x509.Certificate{leaf},
			reason: "Verified certificate chain unavailable",
		},
		{
			name:   "empty verified chains",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{},
			reason: "Verified certificate chain unavailable",
		},
		{
			name:   "missing chains precede unsupported leaf key",
			peers:  []*x509.Certificate{unknownKey},
			reason: "Verified certificate chain unavailable",
		},
		{
			name:   "unsupported leaf key",
			peers:  []*x509.Certificate{unknownKey},
			chains: [][]*x509.Certificate{{leaf, root}},
			reason: "Leaf certificate key strength unavailable or unsupported",
		},
		{
			name:   "typed nil leaf key",
			peers:  []*x509.Certificate{typedNilKey},
			chains: [][]*x509.Certificate{{leaf, root}},
			reason: "Leaf certificate key strength unavailable or unsupported",
		},
		{
			name:   "unsupported leaf precedes empty chain",
			peers:  []*x509.Certificate{unknownKey},
			chains: [][]*x509.Certificate{nil},
			reason: "Leaf certificate key strength unavailable or unsupported",
		},
		{
			name:   "nil first chain",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{nil, {leaf, root}},
			reason: "Verified certificate chain unavailable",
		},
		{
			name:   "empty first chain",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{}, {leaf, root}},
			reason: "Verified certificate chain unavailable",
		},
		{
			name:   "single anchor ignores unknown signature",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{unknownSignature}},
			want:   256,
		},
		{
			name:   "single anchor ignores weak signature",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{root}},
			want:   256,
		},
		{
			name:   "peer leaf bounds a disjoint verified chain",
			peers:  []*x509.Certificate{medium},
			chains: [][]*x509.Certificate{{root}},
			want:   192,
		},
		{
			name:   "peer signature is only inspected in verified chains",
			peers:  []*x509.Certificate{unknownSignature},
			chains: [][]*x509.Certificate{{root}},
			want:   256,
		},
		{
			name:   "anchor key limits strength",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{leaf, weakKey}},
			want:   112,
		},
		{
			name:   "anchor key is still required",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{leaf, unknownBoth}},
			reason: "Certificate chain key strength unavailable or unsupported",
		},
		{
			name:   "chain key failure precedes its signature failure",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{unknownBoth, root}},
			reason: "Certificate chain key strength unavailable or unsupported",
		},
		{
			name:   "non-anchor signature is required",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{unknownSignature, root}},
			reason: "Certificate chain signature strength unavailable or unsupported",
		},
		{
			name:   "non-anchor signature limits strength",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{weakSignature, root}},
			want:   128,
		},
		{
			name:   "non-anchor key limits strength",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{weakKey, root}},
			want:   112,
		},
		{
			name:   "intermediate key limits strength",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{leaf, weakKey, root}},
			want:   112,
		},
		{
			name:   "intermediate signature limits strength",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{leaf, weakSignature, root}},
			want:   128,
		},
		{
			name:   "strong later chain does not replace previous minimum",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{weakKey, root}, {leaf, root}},
			want:   112,
		},
		{
			name:   "weak later chain lowers minimum",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{leaf, root}, {weakKey, root}},
			want:   112,
		},
		{
			name:   "all chains contribute key and signature minima",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{weakSignature, root}, {weakKey, root}, {medium, root}},
			want:   112,
		},
		{
			name:   "empty later chain invalidates partial estimate",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{weakSignature, root}, {}},
			reason: "Verified certificate chain unavailable",
		},
		{
			name:   "later key failure invalidates partial estimate",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{weakKey, root}, {unknownKey}},
			reason: "Certificate chain key strength unavailable or unsupported",
		},
		{
			name:   "first chain key failure precedes later empty chain",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{unknownKey}, {}},
			reason: "Certificate chain key strength unavailable or unsupported",
		},
		{
			name:   "first chain signature failure precedes later key failure",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{unknownSignature, root}, {unknownKey}},
			reason: "Certificate chain signature strength unavailable or unsupported",
		},
		{
			name:   "first chain key failure precedes later signature failure",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{unknownKey}, {unknownSignature, root}},
			reason: "Certificate chain key strength unavailable or unsupported",
		},
		{
			name:   "earlier signature failure precedes later key in same chain",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{unknownSignature, unknownKey, root}},
			reason: "Certificate chain signature strength unavailable or unsupported",
		},
		{
			name:   "earlier key failure precedes later signature in same chain",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{unknownKey, unknownSignature, root}},
			reason: "Certificate chain key strength unavailable or unsupported",
		},
		{
			name:   "three certificate chain",
			peers:  []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{leaf, medium, root}},
			want:   192,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := tls.ConnectionState{PeerCertificates: tc.peers, VerifiedChains: tc.chains}
			got, reason := verifiedCertificateStrength(state)
			if got != tc.want || reason != tc.reason {
				t.Fatalf(
					"verified certificate strength = %d (%q), want %d (%q)",
					got,
					reason,
					tc.want,
					tc.reason,
				)
			}
		})
	}
}

type certificateStrengthTraceCurve struct {
	elliptic.Curve
	label string
	calls *[]string
}

func (c certificateStrengthTraceCurve) Params() *elliptic.CurveParams {
	*c.calls = append(*c.calls, c.label)
	return c.Curve.Params()
}

func TestVerifiedCertificateStrengthEvaluationOrder(t *testing.T) {
	for _, tc := range []struct {
		name      string
		signature x509.SignatureAlgorithm
		want      int
		reason    string
		calls     []string
	}{
		{
			name:      "all chains and repeated anchor",
			signature: x509.ECDSAWithSHA384,
			want:      128,
			calls:     []string{"leaf", "leaf", "intermediate", "anchor", "anchor"},
		},
		{
			name:      "first failure stops traversal",
			signature: x509.UnknownSignatureAlgorithm,
			reason:    "Certificate chain signature strength unavailable or unsupported",
			calls:     []string{"leaf", "leaf", "intermediate"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := []string{}
			certificate := func(label string, curve elliptic.Curve, signature x509.SignatureAlgorithm) *x509.Certificate {
				return &x509.Certificate{
					PublicKey: &ecdsa.PublicKey{
						Curve: certificateStrengthTraceCurve{Curve: curve, label: label, calls: &calls},
					},
					SignatureAlgorithm: signature,
				}
			}
			leaf := certificate("leaf", elliptic.P521(), x509.ECDSAWithSHA512)
			intermediate := certificate("intermediate", elliptic.P256(), tc.signature)
			anchor := certificate("anchor", elliptic.P521(), x509.UnknownSignatureAlgorithm)
			state := tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{leaf},
				VerifiedChains:   [][]*x509.Certificate{{leaf, intermediate, anchor}, {anchor}},
			}
			got, reason := verifiedCertificateStrength(state)
			if got != tc.want || reason != tc.reason || !slices.Equal(calls, tc.calls) {
				t.Fatalf(
					"strength = %d (%q), calls = %v; want %d (%q), calls = %v",
					got,
					reason,
					calls,
					tc.want,
					tc.reason,
					tc.calls,
				)
			}
		})
	}
}

func TestTLSCertificateValidityRecordingBoundaries(t *testing.T) {
	start := time.Date(2030, time.July, 9, 10, 11, 12, 123, time.FixedZone("fixture", 90*60))
	certificate := func(name string, raw []byte, from time.Time) *x509.Certificate {
		return &x509.Certificate{
			Raw: raw, Subject: pkix.Name{CommonName: name},
			PublicKey: testRSAKey(3072), SignatureAlgorithm: x509.SHA256WithRSA,
			NotBefore: from, NotAfter: from.Add(time.Hour),
		}
	}
	leaf := certificate("leaf", []byte{1}, start)
	leaf.DNSNames = []string{"smtp.fixture.example", "other.fixture.example"}
	leaf.IPAddresses = []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}
	root := certificate("root", []byte{2}, start.Add(-24*time.Hour))
	leafDERCopy := certificate("ignored leaf", []byte{1}, start.Add(24*time.Hour))
	rootDERCopy := certificate("first root", []byte{2}, start.Add(48*time.Hour))
	emptyA := certificate("empty a", nil, start)
	emptyB := certificate("empty b", []byte{}, start.Add(time.Hour))
	distinctDER := certificate("leaf", []byte{3}, start)
	unnamed := certificate("", []byte{4}, time.Time{})
	unnamed.NotAfter = time.Time{}
	spaced := certificate("  spaced  ", []byte{5}, start)
	unrated := certificate("unrated", []byte{6}, start)
	unrated.PublicKey = nil

	for _, tc := range []struct {
		name   string
		peers  []*x509.Certificate
		chains [][]*x509.Certificate
		want   []certificateValidity
	}{
		{name: "nil collections", want: []certificateValidity{}},
		{
			name: "empty collections", peers: []*x509.Certificate{}, chains: [][]*x509.Certificate{},
			want: []certificateValidity{},
		},
		{
			name: "empty chains", chains: [][]*x509.Certificate{nil, {}},
			want: []certificateValidity{},
		},
		{
			name: "peer certificate only", peers: []*x509.Certificate{leaf},
			want: []certificateValidity{{label: "TLS certificate 1 (CN=leaf)", start: start, end: start.Add(time.Hour)}},
		},
		{
			name: "verified chains only", chains: [][]*x509.Certificate{{root, leaf}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=root)", start: root.NotBefore, end: root.NotAfter},
				{label: "TLS certificate 2 (CN=leaf)", start: start, end: start.Add(time.Hour)},
			},
		},
		{
			name: "peer then chain order", peers: []*x509.Certificate{leaf, emptyA},
			chains: [][]*x509.Certificate{{root}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=leaf)", start: start, end: start.Add(time.Hour)},
				{label: "TLS certificate 2 (CN=empty a)", start: emptyA.NotBefore, end: emptyA.NotAfter},
				{label: "TLS certificate 3 (CN=root)", start: root.NotBefore, end: root.NotAfter},
			},
		},
		{
			name: "same pointer repeats", peers: []*x509.Certificate{leaf, leaf},
			chains: [][]*x509.Certificate{{leaf, root, root}, {root, leaf}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=leaf)", start: start, end: start.Add(time.Hour)},
				{label: "TLS certificate 2 (CN=root)", start: root.NotBefore, end: root.NotAfter},
			},
		},
		{
			name: "same DER distinct pointers", peers: []*x509.Certificate{leaf, leafDERCopy},
			chains: [][]*x509.Certificate{{leafDERCopy, root}, {rootDERCopy}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=leaf)", start: start, end: start.Add(time.Hour)},
				{label: "TLS certificate 2 (CN=root)", start: root.NotBefore, end: root.NotAfter},
			},
		},
		{
			name: "chain DER first occurrence wins", peers: []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{{rootDERCopy}, {root}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=leaf)", start: start, end: start.Add(time.Hour)},
				{label: "TLS certificate 2 (CN=first root)", start: rootDERCopy.NotBefore, end: rootDERCopy.NotAfter},
			},
		},
		{
			name: "peer DER first occurrence wins", peers: []*x509.Certificate{leafDERCopy},
			chains: [][]*x509.Certificate{{leaf, root}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=ignored leaf)", start: leafDERCopy.NotBefore, end: leafDERCopy.NotAfter},
				{label: "TLS certificate 2 (CN=root)", start: root.NotBefore, end: root.NotAfter},
			},
		},
		{
			name: "distinct empty DER pointers retained", peers: []*x509.Certificate{emptyA, emptyB},
			chains: [][]*x509.Certificate{{emptyA, emptyB}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=empty a)", start: emptyA.NotBefore, end: emptyA.NotAfter},
				{label: "TLS certificate 2 (CN=empty b)", start: emptyB.NotBefore, end: emptyB.NotAfter},
			},
		},
		{
			name: "repeated empty DER pointer deduplicated", peers: []*x509.Certificate{emptyA, emptyA},
			chains: [][]*x509.Certificate{{emptyA}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=empty a)", start: emptyA.NotBefore, end: emptyA.NotAfter},
			},
		},
		{
			name: "equal metadata distinct DER retained", peers: []*x509.Certificate{leaf, distinctDER},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=leaf)", start: start, end: start.Add(time.Hour)},
				{label: "TLS certificate 2 (CN=leaf)", start: start, end: start.Add(time.Hour)},
			},
		},
		{
			name: "unnamed certificate and zero times", peers: []*x509.Certificate{unnamed},
			want: []certificateValidity{{label: "TLS certificate 1", start: time.Time{}, end: time.Time{}}},
		},
		{
			name: "common name not normalized", peers: []*x509.Certificate{spaced},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=  spaced  )", start: start, end: start.Add(time.Hour)},
			},
		},
		{
			name: "chain order across empty chains", peers: []*x509.Certificate{leaf},
			chains: [][]*x509.Certificate{nil, {root}, {}, {emptyA, root}},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=leaf)", start: start, end: start.Add(time.Hour)},
				{label: "TLS certificate 2 (CN=root)", start: root.NotBefore, end: root.NotAfter},
				{label: "TLS certificate 3 (CN=empty a)", start: emptyA.NotBefore, end: emptyA.NotAfter},
			},
		},
		{
			name: "unsupported key still records validity", peers: []*x509.Certificate{unrated},
			want: []certificateValidity{
				{label: "TLS certificate 1 (CN=unrated)", start: start, end: start.Add(time.Hour)},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := tls.ConnectionState{
				Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, CurveID: tls.CurveP384,
				PeerCertificates: tc.peers, VerifiedChains: tc.chains,
			}
			report := NewTestReport(&bytes.Buffer{}, false)
			report.TLS(state)
			if !reflect.DeepEqual(report.tlsValidity, tc.want) {
				t.Fatalf("recorded certificate validity = %#v, want %#v", report.tlsValidity, tc.want)
			}
		})
	}
}

func TestTLSCertificateValidityOwnsMetadataAndReplacesState(t *testing.T) {
	state := strongTLSState()
	cert := state.PeerCertificates[0]
	start := time.Date(2030, time.July, 9, 10, 11, 12, 123, time.UTC)
	cert.NotBefore, cert.NotAfter = start, start.Add(time.Hour)
	report := NewTestReport(&bytes.Buffer{}, false)
	report.TLS(state)
	want := []certificateValidity{
		{label: "TLS certificate 1 (CN=smtp.corp.example)", start: start, end: start.Add(time.Hour)},
	}
	cert.Subject.CommonName = "changed"
	cert.NotBefore, cert.NotAfter = start.Add(24*time.Hour), start.Add(48*time.Hour)
	if !reflect.DeepEqual(report.tlsValidity, want) {
		t.Fatalf("source mutation changed recorded validity: %#v, want %#v", report.tlsValidity, want)
	}
	report.TLS(state)
	want = []certificateValidity{
		{label: "TLS certificate 1 (CN=changed)", start: cert.NotBefore, end: cert.NotAfter},
	}
	if !reflect.DeepEqual(report.tlsValidity, want) {
		t.Fatalf("second observation did not replace validity: %#v, want %#v", report.tlsValidity, want)
	}
	report.TLS(tls.ConnectionState{})
	if report.tlsValidity == nil || len(report.tlsValidity) != 0 {
		t.Fatalf("empty observation did not replace validity with a nonnil empty slice: %#v", report.tlsValidity)
	}
	empty := NewTestReport(&bytes.Buffer{}, false)
	empty.TLS(tls.ConnectionState{})
	detailsMatch := reflect.DeepEqual(report.tlsDetails, empty.tlsDetails)
	cryptoMatch := reflect.DeepEqual(report.tlsCrypto, empty.tlsCrypto)
	strengthCleared := report.tlsStrength == 0 && report.tlsStrengthReason == "TLS version unavailable or unsupported"
	transportMatches := report.values["Transport security"] == empty.values["Transport security"]
	if !detailsMatch || !cryptoMatch || !strengthCleared || !transportMatches {
		t.Fatal("empty observation retained prior TLS detail, crypto, strength or transport state")
	}
}

func TestTLSNilReceiverDoesNotInspectCertificates(_ *testing.T) {
	var report *TestReport
	report.TLS(tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{nil},
		VerifiedChains:   [][]*x509.Certificate{{nil}},
	})
}

func TestTLSDebugStrengthColumn(t *testing.T) {
	state := strongTLSState()
	state.PeerCertificates[0].PublicKey = testRSAKey(2048)
	report := NewTestReport(&bytes.Buffer{}, false)
	report.TLS(state)
	want := map[string]string{
		"Cipher suite":               "~256bit",
		"Key exchange":               "~192bit",
		"Certificate key":            "~112bit",
		"Certificate signature":      "-",
		"Verified certificate chain": "~112bit",
		"TLS overall strength":       "~112bit",
	}
	for _, row := range report.cryptoTable().rows {
		if len(row) != 3 {
			t.Fatalf("TLS row has %d columns: %v", len(row), row)
		}
		key, keyOK := row[0].(string)
		if !keyOK {
			t.Fatalf("TLS row label has type %T, want string", row[0])
		}
		if strength, ok := want[key]; ok {
			if row[2] != strength {
				t.Errorf("%s strength = %v, want %s", key, row[2], strength)
			}
			delete(want, key)
		}
	}
	if len(want) > 0 {
		t.Errorf("missing TLS rows: %v", want)
	}
	for _, format := range []reportFormat{reportTerminal, reportHTML, reportPlain} {
		result := report.renderTLSDetails(format)
		for _, strength := range []string{"~256bit", "~192bit", "~112bit"} {
			if !strings.Contains(result, strength) {
				t.Errorf("format=%v: missing strength %s:\n%s", format, strength, result)
			}
		}
		if format != reportPlain && !strings.Contains(strings.ToLower(result), "nist strength") {
			t.Errorf("format=%v: missing strength column header:\n%s", format, result)
		}
		if format == reportPlain && !strings.Contains(result, "TLS overall strength: Weakest observable TLS component (~112bit)") {
			t.Errorf("plain-text report lost overall estimate:\n%s", result)
		}
	}
}

func TestTLSDebugUnavailableStrength(t *testing.T) {
	report := NewTestReport(&bytes.Buffer{}, false)
	for _, format := range []reportFormat{reportTerminal, reportHTML, reportPlain} {
		if result := report.renderTLSDetails(format); !strings.Contains(result, "TLS not established / unavailable") {
			t.Errorf("format=%v: missing TLS status:\n%s", format, result)
		}
	}
	state := strongTLSState()
	state.CurveID = 0
	report.TLS(state)
	for _, row := range report.cryptoTable().rows {
		if len(row) != 3 {
			t.Fatalf("TLS row has %d columns: %v", len(row), row)
		}
		if (row[0] == "Key exchange" || row[0] == "Overall strength") && row[2] != "Unavailable" {
			t.Errorf("unsupported strength reported as known: %v", row)
		}
	}
	if result := report.renderTLSDetails(reportPlain); !strings.Contains(result, "Key exchange strength unavailable or unsupported") {
		t.Errorf("missing explanation for unavailable overall estimate:\n%s", result)
	}
}

func TestTLSDebugDetailsInEmailSnapshot(t *testing.T) {
	state := strongTLSState()
	state.PeerCertificates[0].Subject.CommonName = `<smtp>&.corp.example`
	report := NewTestReport(&bytes.Buffer{}, false)
	report.EnableDebug()
	report.Value("AD domain", "corp.example")
	report.TLS(state)
	data, err := report.TestMessage("self@corp.example", []string{"self@corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	bodies := testmailBodies(t, message)
	for format, body := range bodies {
		for _, want := range []string{
			"Server TLS certificate / connection", "Certificate key", "ECDSA P-384",
			"Key exchange", state.CurveID.String(), tls.CipherSuiteName(state.CipherSuite), "~192bit", "Overall strength",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing TLS detail %q:\n%s", format, want, body)
			}
		}
	}
	if strings.Contains(bodies["text/html"], "<smtp>") || !strings.Contains(bodies["text/html"], "&lt;smtp&gt;") {
		t.Fatal("certificate metadata not escaped in HTML")
	}
	report.debug = false
	if strings.Contains(report.renderFormat(reportPlain), "Certificate key") {
		t.Fatal("TLS detail table shown without debug")
	}
}
