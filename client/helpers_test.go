package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adcli"
)

func TestResolveTargetDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	got, err := ResolveTarget(Target{Domain: "Corp.Example."})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	if got.Auth != AuthGSSAPI || got.Domain != "corp.example" || got.Realm != "CORP.EXAMPLE" ||
		got.Relay != "mailgw.corp.example" || got.Hostname != "localhost" || got.SPN != "smtp/mailgw.corp.example" {
		t.Fatalf("unexpected resolved GSSAPI target: %+v", got)
	}

	mtlsTarget, err := ResolveTarget(Target{
		Auth:     AuthMTLS,
		Domain:   "corp.example",
		Relay:    "relay.corp.example",
		Hostname: "host01.corp.example",
	})
	if err != nil {
		t.Fatalf("ResolveTarget(mTLS): %v", err)
	}
	if mtlsTarget.Realm != "" || mtlsTarget.SPN != "" || mtlsTarget.Relay != "relay.corp.example" || mtlsTarget.Hostname != "host01.corp.example" {
		t.Fatalf("unexpected resolved mTLS target: %+v", mtlsTarget)
	}

	normTarget, err := ResolveTarget(Target{
		Domain: "corp.example",
		Realm:  " corp.example ",
		SPN:    " smtp/mailgw.corp.example ",
	})
	if err != nil || normTarget.Realm != "CORP.EXAMPLE" || normTarget.SPN != "smtp/mailgw.corp.example" {
		t.Fatalf("expected canonicalized Realm/SPN, got (%+v, %v)", normTarget, err)
	}

	for _, bad := range []Target{
		{Domain: ""},
		{Domain: "corp.example", Auth: "invalid"},
		{Domain: "corp.example", Realm: "BAD/REALM"},
		{Domain: "corp.example", Relay: "127.0.0.1"},
		{Domain: "corp.example", Hostname: "127.0.0.1"},
		{Domain: "corp.example", SPN: "smtp/bad\r\n"},
	} {
		if _, badErr := ResolveTarget(bad); badErr == nil {
			t.Fatalf("expected invalid target %+v to fail", bad)
		}
	}
}

func TestValidateSenderAddressAndNormalizeRecipients(t *testing.T) {
	t.Parallel()

	sender, err := ValidateSenderAddress("  alice@corp.example  ")
	if err != nil || sender != "alice@corp.example" {
		t.Fatalf("ValidateSenderAddress = (%q, %v)", sender, err)
	}
	for _, bad := range []string{"", "alice", "alice@corp.example\r\n", "alice@corp.example\x00"} {
		if _, badErr := ValidateSenderAddress(bad); badErr == nil {
			t.Fatalf("expected ValidateSenderAddress(%q) to fail", bad)
		}
	}

	rcpts, err := NormalizeRecipients([]string{"bob", "carol@other.test"}, "corp.example")
	want := []string{"bob@corp.example", "carol@other.test"}
	if err != nil || !reflect.DeepEqual(rcpts, want) {
		t.Fatalf("NormalizeRecipients = (%v, %v), want (%v, nil)", rcpts, err, want)
	}
	if _, badErr := NormalizeRecipients([]string{"bad\r\n@corp.example"}, "corp.example"); badErr == nil {
		t.Fatal("expected control character in recipient to fail")
	}
}

func TestLoadAuthConfigAndNewDNSOnlyAD(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Helper Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if writeErr := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	sum := sha256.Sum256(caDER)
	cert, trust, err := LoadAuthConfig(TLSFiles{
		CAPath:          caPath,
		RootMode:        RootsReplace,
		AllowCertSHA256: []string{hex.EncodeToString(sum[:])},
	})
	if err != nil || cert != nil || trust.Mode != RootsReplace || len(trust.Certificates) != 1 || len(trust.Allow) != 1 {
		t.Fatalf("LoadAuthConfig = (%v, %+v, %v)", cert, trust, err)
	}

	ad, err := NewDNSOnlyAD(adcli.ClientConfig{Domain: "corp.example"})
	if err != nil {
		t.Fatalf("NewDNSOnlyAD: %v", err)
	}
	defer func() { _ = ad.Close(t.Context()) }()
	if _, dnsErr := ad.DNS(); dnsErr != nil {
		t.Fatalf("expected DNS-only AD client to support DNS(): %v", dnsErr)
	}
}

func TestValidateTLSFiles(t *testing.T) {
	t.Parallel()

	for _, ok := range []struct {
		auth    AuthMode
		tlsMode TLSMode
		files   TLSFiles
	}{
		{"", TLSRequired, TLSFiles{}},
		{AuthGSSAPI, TLSOff, TLSFiles{}},
		{AuthGSSAPI, TLSRequired, TLSFiles{CAPath: "ca.pem", RootMode: RootsReplace}},
		{AuthMTLS, TLSRequired, TLSFiles{ClientCertPath: "c.pem", ClientKeyPath: "c.key"}},
		{AuthMTLSExternal, TLSImplicit, TLSFiles{ClientCertPath: "c.pem", ClientKeyPath: "c.key", ExpiredServerCertificateGrace: time.Hour}},
	} {
		if err := ValidateTLSFiles(ok.auth, ok.tlsMode, ok.files); err != nil {
			t.Fatalf("ValidateTLSFiles(%q, %q, %+v) unexpected err: %v", ok.auth, ok.tlsMode, ok.files, err)
		}
	}

	for _, bad := range []struct {
		auth    AuthMode
		tlsMode TLSMode
		files   TLSFiles
	}{
		{"invalid", TLSRequired, TLSFiles{}},
		{AuthGSSAPI, TLSRequired, TLSFiles{ClientCertPath: "c.pem"}},
		{AuthGSSAPI, TLSRequired, TLSFiles{ClientKeyPath: "c.key"}},
		{AuthMTLS, TLSRequired, TLSFiles{}},
		{AuthMTLS, TLSRequired, TLSFiles{ClientCertPath: "c.pem"}},
		{AuthMTLSExternal, TLSRequired, TLSFiles{ClientKeyPath: "c.key"}},
		{AuthGSSAPI, TLSRequired, TLSFiles{ExpiredServerCertificateGrace: -time.Second}},
		{AuthMTLS, TLSOff, TLSFiles{ClientCertPath: "c.pem", ClientKeyPath: "c.key"}},
		{AuthGSSAPI, TLSOff, TLSFiles{CAPath: "ca.pem"}},
		{AuthGSSAPI, TLSOff, TLSFiles{RootMode: RootsReplace}},
		{AuthGSSAPI, TLSOff, TLSFiles{AllowCertSHA256: []string{"deadbeef"}}},
		{AuthGSSAPI, TLSOff, TLSFiles{ExpiredServerCertificateGrace: time.Hour}},
		{AuthGSSAPI, TLSOff, TLSFiles{InsecureAllowUnverifiableIssuer: true}},
	} {
		if err := ValidateTLSFiles(bad.auth, bad.tlsMode, bad.files); err == nil {
			t.Fatalf("expected ValidateTLSFiles(%q, %q, %+v) to fail", bad.auth, bad.tlsMode, bad.files)
		}
	}
}
