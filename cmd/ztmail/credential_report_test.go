package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/kerberos"
)

func TestCredentialSourceReportPaths(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KRB5CCNAME", "FILE:"+filepath.Join(dir, "default.cache"))
	for _, tc := range []struct {
		name string
		o    operationOptions
		path string
	}{
		{"keytab", operationOptions{commandFlags: commandFlags{auth: "auto", keytab: filepath.Join(dir, "mail.keytab")}}, filepath.Join(dir, "mail.keytab")},
		{"pkinit", operationOptions{commandFlags: commandFlags{auth: "auto", pkinitCert: filepath.Join(dir, "user.pem"), pkinitKey: filepath.Join(dir, "user.key")}}, filepath.Join(dir, "user.pem")},
		{"cache", operationOptions{commandFlags: commandFlags{auth: "auto", ccache: filepath.Join(dir, "mail.cache")}}, filepath.Join(dir, "mail.cache")},
		{"environment", operationOptions{commandFlags: commandFlags{auth: "ccache"}}, filepath.Join(dir, "default.cache")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credentials, err := credentialConfig(tc.o).Build()
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			report := newTestReport(&output, false)
			reportCredentialSource(report, credentials.Source, credentials)
			var result error
			report.Finish(&result)
			if result != nil || !strings.Contains(output.String(), string(credentials.Source)+" ("+tc.path+")") {
				t.Fatalf("missing resolved credential path: err=%v\n%s", result, &output)
			}
		})
	}
}

func TestCredentialSourcePathClearedOnFallback(t *testing.T) {
	var output bytes.Buffer
	report := newTestReport(&output, false)
	reportCredentialSource(report, kerberos.SourceKeytab, kerberos.Options{Keytab: "/old.keytab"})
	reportCredentialSource(report, kerberos.SourcePassword, kerberos.Options{})
	var err error
	report.Finish(&err)
	if err != nil || strings.Contains(output.String(), "/old.keytab") || !strings.Contains(output.String(), "password") {
		t.Fatalf("stale credential path after password fallback: %v\n%s", err, &output)
	}
}

func TestCredentialSourceUnknownPathDoesNotGuess(t *testing.T) {
	var output bytes.Buffer
	report := newTestReport(&output, false)
	reportCredentialSource(report, kerberos.SourceCCache, kerberos.Options{})
	var err error
	report.Finish(&err)
	if err != nil || strings.Contains(output.String(), "ccache (") || !strings.Contains(output.String(), "ccache") {
		t.Fatalf("invented cache path: %v\n%s", err, &output)
	}
}

func TestCredentialSourcesWithoutFilesClearPaths(t *testing.T) {
	for _, source := range []kerberos.Source{
		kerberos.SourceAuto, kerberos.SourceSSPI, kerberos.SourcePassword, kerberos.Source("future-source"),
	} {
		t.Run(string(source), func(t *testing.T) {
			var output bytes.Buffer
			report := newTestReport(&output, false)
			var credentials kerberos.Options
			credentials.Keytab, credentials.CCache = "/unused-sender.keytab", "/unused-sender.cache"
			reportCredentialSource(report, kerberos.SourceKeytab, credentials)
			reportCredentialSource(report, source, credentials)
			var err error
			report.Finish(&err)
			if err != nil || strings.Contains(output.String(), "/unused-sender.") {
				t.Fatalf("non-file source retained a credential path: %v\n%s", err, output.String())
			}
			if !strings.Contains(output.String(), string(source)) {
				t.Fatalf("selected source missing: %s", output.String())
			}
		})
	}
}
