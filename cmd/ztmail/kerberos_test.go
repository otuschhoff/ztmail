package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/ztmail/internal/mail"
)

func TestSummarizeADFailure(t *testing.T) {
	cacheErr := errors.New("missing credential cache")
	failure := &dns.Failure{
		Stage: "query", Kind: dnsmessage.TypeAAAA,
		Server: netip.MustParseAddrPort("127.0.0.1:53"),
		Cause:  fmt.Errorf("%w: incomplete negative proof", dns.ErrMalformed),
	}
	cause := errors.Join(cacheErr, errADPasswordFailure, errADCredentialsUnavailable,
		fmt.Errorf("https://operation.invalid/KdcProxy: %w", errors.Join(dns.ErrUnavailable, failure, failure)))
	o := operationOptions{commandFlags: commandFlags{domain: "corp.example", realm: "CORP.EXAMPLE"}}
	got := summarizeADFailure(o, cause)
	want := `AD DNS discovery failed for domain "corp.example" (realm "CORP.EXAMPLE"): AAAA query via 127.0.0.1:53: malformed DNS response: incomplete negative proof; check the DNS server or specify --dns-server with an AD-capable DNS server IP; use --verbose for the full credential and Kerberos errors`
	if got.Error() != want {
		t.Fatalf("got %q; want %q", got, want)
	}
	for _, preserved := range []error{cause, cacheErr, errADPasswordFailure, errADCredentialsUnavailable, dns.ErrMalformed, dns.ErrUnavailable} {
		if !errors.Is(got, preserved) {
			t.Errorf("summary lost cause %v", preserved)
		}
	}
	var detail *dns.Failure
	if !errors.As(got, &detail) || detail != failure {
		t.Fatal("summary lost structured DNS failure")
	}
	o.verbose = true
	if got := summarizeADFailure(o, cause); got != cause { //nolint:errorlint // This assertion requires identical error identity, not merely a matching wrapped cause.
		t.Fatal("verbose output did not retain the full error")
	}
	o.verbose = false
	for _, unchanged := range []error{
		nil, errors.New("password rejected"), dns.ErrUnavailable,
		errors.Join(cause, errADCleanup), errors.Join(cause, context.Canceled),
		errors.Join(cause, mail.ErrOutputFailed), errors.Join(cause, mail.ErrAcceptedOutput),
	} {
		if got := summarizeADFailure(o, unchanged); got != unchanged { //nolint:errorlint // Safety-critical bypasses must return the original error object, not a wrapper.
			t.Fatalf("unrelated or safety-critical error was summarized: %v", got)
		}
	}
}

func TestADDNSIPv4OnlyResponse(t *testing.T) {
	for _, test := range []struct {
		name    string
		withSOA bool
		rcode   dnsmessage.RCode
		issue   error
	}{
		{name: "nodata", withSOA: true},
		{name: "malformed", issue: dns.ErrMalformed},
		{name: "servfail", rcode: dnsmessage.RCodeServerFailure, issue: dns.ErrUnavailable},
		{name: "nxdomain", withSOA: true, rcode: dnsmessage.RCodeNameError},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings, err := adOptionsForCredentials(operationOptions{commandFlags: commandFlags{domain: "corp.example"}}, kerberos.Options{})
			if err != nil {
				t.Fatal(err)
			}
			var workers sync.WaitGroup
			defer workers.Wait()
			client, err := dns.New(dns.Options{
				Servers:      []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")},
				HostPolicies: settings.DNS.DNS.HostPolicies,
				DialContext: func(_ context.Context, network, _ string) (net.Conn, error) {
					if network != "udp" {
						return nil, fmt.Errorf("unexpected DNS transport %q", network)
					}
					conn, peer := net.Pipe()
					workers.Go(func() {
						defer func() {
							if closeErr := peer.Close(); closeErr != nil {
								t.Error(closeErr)
							}
						}()
						if deadlineErr := peer.SetDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
							t.Error(deadlineErr)
							return
						}
						packet := make([]byte, 65535)
						n, packetErr := peer.Read(packet)
						if packetErr != nil {
							t.Error(packetErr)
							return
						}
						var response dnsmessage.Message
						if unpackErr := response.Unpack(packet[:n]); unpackErr != nil {
							t.Error(unpackErr)
							return
						}
						response.Response = true
						response.RecursionAvailable = true
						question := response.Questions[0]
						switch question.Type {
						case dnsmessage.TypeA:
							response.Answers = []dnsmessage.Resource{{
								Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
								Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
							}}
						case dnsmessage.TypeAAAA:
							response.RCode = test.rcode
							if test.withSOA {
								response.Authorities = []dnsmessage.Resource{{
									Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("corp.example."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60},
									Body: &dnsmessage.SOAResource{
										NS:   dnsmessage.MustNewName("ns.corp.example."),
										MBox: dnsmessage.MustNewName("admin.corp.example."), Serial: 1, MinTTL: 60,
									},
								}}
							}
						case dnsmessage.TypeNS, dnsmessage.TypeCNAME, dnsmessage.TypeSOA,
							dnsmessage.TypePTR, dnsmessage.TypeMX, dnsmessage.TypeTXT,
							dnsmessage.TypeSRV, dnsmessage.TypeOPT, dnsmessage.TypeSVCB,
							dnsmessage.TypeHTTPS, dnsmessage.TypeWKS, dnsmessage.TypeHINFO,
							dnsmessage.TypeMINFO, dnsmessage.TypeAXFR, dnsmessage.TypeALL:
							fallthrough
						default:
							t.Errorf("unexpected DNS question: %v", question)
							return
						}
						reply, packetErr := response.Pack()
						if packetErr != nil {
							t.Error(packetErr)
							return
						}
						if _, writeErr := peer.Write(reply); writeErr != nil {
							t.Error(writeErr)
						}
					})
					return conn, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := client.Close(context.Background()); closeErr != nil {
					t.Error(closeErr)
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			result, err := client.LookupHost(ctx, "dc.corp.example")
			if err != nil || !reflect.DeepEqual(result.Addresses, []netip.Addr{netip.MustParseAddr("192.0.2.1")}) {
				t.Fatalf("working IPv4 result discarded after AAAA %s: result=%v err=%v", test.name, result, err)
			}
			if test.issue != nil {
				for _, issue := range result.Issues {
					if issue.Kind == dnsmessage.TypeAAAA && errors.Is(issue.Cause, test.issue) {
						return
					}
				}
				t.Fatalf("AAAA %s diagnostic lost: %v", test.name, result.Issues)
			}
		})
	}
}

func TestExplicitServicePrincipalIsPreserved(t *testing.T) {
	credentials, err := credentialOptions(operationOptions{commandFlags: commandFlags{
		auth: "keytab", keytab: "mailer.keytab",
		principal: "smtp/relay.example.com", realm: "EXAMPLE.COM",
	}})
	if err != nil || credentials.Principal != "smtp/relay.example.com@EXAMPLE.COM" {
		t.Fatalf("explicit principal=%q err=%v", credentials.Principal, err)
	}
}

func TestSelectADSessionTriesPrincipals(t *testing.T) {
	var attempts []string
	selected := &adSession{mail: "canonical@example.com"}
	got, err := selectADSession(context.Background(), []string{"bad", "no-mail", "good", "unused"},
		func(_ context.Context, principal string) (*adSession, error) {
			attempts = append(attempts, principal)
			if principal != "good" {
				return nil, errors.New("not usable")
			}
			return selected, nil
		})
	if err != nil || got != selected || !reflect.DeepEqual(attempts, []string{"bad", "no-mail", "good"}) {
		t.Fatalf("got=%v attempts=%v err=%v", got, attempts, err)
	}
}

func TestSelectADSessionFailures(t *testing.T) {
	for _, stop := range []error{errors.New("authentication failed"), kerberos.ErrCapacity, errADCleanup} {
		calls := 0
		_, err := selectADSession(context.Background(), []string{"one", "two"}, func(context.Context, string) (*adSession, error) {
			calls++
			return nil, stop
		})
		wantCalls := 2
		if errors.Is(stop, kerberos.ErrCapacity) || errors.Is(stop, errADCleanup) {
			wantCalls = 1
		}
		if calls != wantCalls || !errors.Is(err, stop) || !strings.Contains(err.Error(), "one") {
			t.Fatalf("calls=%d err=%v", calls, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := selectADSession(ctx, []string{"one"}, func(context.Context, string) (*adSession, error) {
		t.Fatal("attempt made after cancellation")
		return nil, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestCredentialOptions(t *testing.T) {
	t.Setenv("KRB5_CONFIG", "/missing/krb5.conf")
	t.Setenv("KRB5CCNAME", "FILE:"+filepath.Join(t.TempDir(), "cache"))
	for _, tt := range []struct {
		o      operationOptions
		source kerberos.Source
	}{
		{operationOptions{commandFlags: commandFlags{auth: "auto", keytab: "mailer.keytab", principal: "mailer", realm: "EXAMPLE.COM"}}, kerberos.SourceKeytab},
		{operationOptions{commandFlags: commandFlags{auth: "auto", pkinitCert: "user.pem", pkinitKey: "user.key", realm: "EXAMPLE.COM"}}, kerberos.SourcePKINIT},
		{operationOptions{commandFlags: commandFlags{auth: "pkinit", pkinitCert: "user.pem", pkinitKey: "user.key", principal: "mailer", realm: "EXAMPLE.COM"}}, kerberos.SourcePKINIT},
		{operationOptions{commandFlags: commandFlags{auth: "auto", ccache: "cache", realm: "EXAMPLE.COM"}}, kerberos.SourceCCache},
		{operationOptions{commandFlags: commandFlags{auth: "ccache", realm: "EXAMPLE.COM"}}, kerberos.SourceCCache},
		{operationOptions{commandFlags: commandFlags{auth: "sspi", realm: "EXAMPLE.COM"}}, kerberos.SourceSSPI},
	} {
		got, err := credentialOptions(tt.o)
		if err != nil || got.Source != tt.source {
			t.Fatalf("options=%+v err=%v", got, err)
		}
		if tt.o.principal != "" && got.Principal != "mailer@EXAMPLE.COM" {
			t.Fatalf("principal=%s", got.Principal)
		}
		if got.Keytab != "" && !filepath.IsAbs(got.Keytab) {
			t.Fatal("relative keytab passed to SDK")
		}
		if got.CCache != "" && !filepath.IsAbs(got.CCache) {
			t.Fatal("relative cache passed to SDK")
		}
		if got.ClientCertFile != "" && (!filepath.IsAbs(got.ClientCertFile) || !filepath.IsAbs(got.ClientKeyFile)) {
			t.Fatal("relative PKINIT certificate or key passed to SDK")
		}
	}
}

func TestPKINITADOptionsConstructsClientWithCA(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "kdc-ca.pem")
	if err := os.WriteFile(caPath, adtest.New(t, adtest.Options{}).CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	o := operationOptions{commandFlags: commandFlags{
		auth:         "pkinit",
		pkinitCert:   "user.pem",
		pkinitKey:    "user.key",
		pkinitCA:     caPath,
		domain:       "corp.example",
		realm:        "CORP.EXAMPLE",
		dnsProbeZone: "example.com",
	}}
	settings, err := adOptions(o)
	if err != nil {
		t.Fatal(err)
	}
	if settings.Credentials.Source != kerberos.SourcePKINIT || settings.Credentials.PKINITTrust == nil {
		t.Fatalf("PKINIT options missing source or trust: %+v", settings.Credentials)
	}
	client, err := adclient.NewAD(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPKINITCredentialsRejectInvalidInputs(t *testing.T) {
	badCA := filepath.Join(t.TempDir(), "bad-ca.pem")
	if err := os.WriteFile(badCA, []byte("not a PEM bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		o    operationOptions
		want string
	}{
		{
			name: "missing cert and key",
			o:    operationOptions{commandFlags: commandFlags{auth: "pkinit", domain: "corp.example", realm: "CORP.EXAMPLE"}},
			want: "requires both --pkinit-cert and --pkinit-key",
		},
		{
			name: "missing CA file",
			o: operationOptions{commandFlags: commandFlags{
				auth: "pkinit", pkinitCert: "user.pem", pkinitKey: "user.key",
				pkinitCA: filepath.Join(t.TempDir(), "missing.pem"), domain: "corp.example", realm: "CORP.EXAMPLE",
			}},
			want: "PKINIT CA bundle",
		},
		{
			name: "malformed CA file",
			o: operationOptions{commandFlags: commandFlags{
				auth: "pkinit", pkinitCert: "user.pem", pkinitKey: "user.key",
				pkinitCA: badCA, domain: "corp.example", realm: "CORP.EXAMPLE",
			}},
			want: "PKINIT CA bundle",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := adOptions(tc.o); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("adOptions(%s) err = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestResolveCCacheFlag(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "cache")
	for _, tc := range []struct {
		name, input, want string
		checkAbs          bool
	}{
		{name: "empty", input: "", want: ""},
		{name: "absolute", input: abs, want: abs},
		{name: "file-absolute", input: "FILE:" + abs, want: "FILE:" + abs},
		{name: "file-empty", input: "FILE:", want: "FILE:"},
		{name: "unsupported-scheme", input: "DIR:/tmp/cache", want: "DIR:/tmp/cache"},
		{name: "relative", input: "rel.ccache", checkAbs: true},
		{name: "file-relative", input: "FILE:rel.ccache", checkAbs: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveCCacheFlag(tc.input)
			if err != nil {
				t.Fatalf("resolveCCacheFlag(%q) err = %v", tc.input, err)
			}
			if tc.checkAbs {
				path := strings.TrimPrefix(got, "FILE:")
				if !filepath.IsAbs(path) || !strings.HasSuffix(path, "rel.ccache") {
					t.Fatalf("resolveCCacheFlag(%q) = %q, want absolute path", tc.input, got)
				}
				return
			}
			if got != tc.want {
				t.Fatalf("resolveCCacheFlag(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestExternalCacheIsReadOnlyAndIgnoresKrbConfig(t *testing.T) {
	t.Setenv("KRB5_CONFIG", filepath.Join(t.TempDir(), "missing.conf"))
	dir := t.TempDir()
	// #nosec G302 -- 0700 owner-only directory is required by adbind/ad ccache parent safety checks.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "external.ccache")
	content := []byte("not a valid credential cache")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	o := operationOptions{commandFlags: commandFlags{
		auth: "ccache", ccache: path, domain: "corp.example", realm: "CORP.EXAMPLE",
		dnsProbeZone: "example.com", spn: "smtp/mailgw.corp.example", from: "override@example.com",
	}}
	session, err := openAD(context.Background(), o)
	if session != nil || !errors.Is(err, kerberos.ErrCCacheInvalid) {
		t.Fatalf("expected cache parse error, not config/network work: session=%v err=%v", session, err)
	}
	after, err := os.ReadFile(path) // #nosec G304 -- path is the synthetic keytab created by this test in t.TempDir.
	if err != nil || string(after) != string(content) {
		t.Fatalf("external cache was modified: after=%q err=%v", after, err)
	}
}

func TestADOptions(t *testing.T) {
	o := operationOptions{commandFlags: commandFlags{auth: "keytab", keytab: "mailer.keytab", domain: "corp.example", realm: "CORP.EXAMPLE", dnsProbeZone: "example.com"}}
	settings, err := adOptions(o)
	if err != nil {
		t.Fatal(err)
	}
	if settings.DNS.Bootstrap != nil || settings.DNS.BootstrapMethods != nil {
		t.Fatal("default must delegate OS DNS bootstrap to adclient")
	}
	if settings.DNS.QualificationPolicy != addns.QualificationOptimistic || settings.DNS.Diagnostics.Enabled {
		t.Fatal("CLI must use optimistic qualification without normal-send diagnostics")
	}
	for _, purpose := range []dns.SummaryPurpose{
		dns.PurposeApplication, dns.PurposeDiscovery, dns.PurposeBootstrap,
		dns.PurposeQualification, dns.PurposeRecursion, dns.PurposeDiagnostic,
	} {
		policy, policyErr := settings.DNS.DNS.HostPolicies.ForPurpose(purpose)
		want := dns.HostPolicy{
			OnFailure: dns.AllowPartial, OnTimeout: dns.AllowPartial,
			OnMalformed: dns.AllowPartial, OnNXDOMAIN: dns.AllowPartial, Preference: dns.PreferIPv4,
		}
		if policyErr != nil || policy != want {
			t.Fatalf("DNS purpose %s must use liberal IPv4-first host resolution: policy=%+v err=%v", purpose, policy, policyErr)
		}
	}
	if settings.Credentials.KDCProvider != nil || settings.Credentials.DialContext != nil {
		t.Fatal("application must not override composed KDC routing")
	}
	client, err := adclient.NewAD(settings)
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := client.Close(context.Background()); closeErr != nil {
		t.Fatal(closeErr)
	}
	o.dnsServers = []string{"192.0.2.1", "[2001:db8::1]:5353"}
	settings, err = adOptions(o)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("[2001:db8::1]:5353")}
	if !reflect.DeepEqual(settings.DNS.Bootstrap, want) || !reflect.DeepEqual(settings.DNS.BootstrapMethods, []addns.BootstrapMethod{addns.BootstrapExplicit}) {
		t.Fatalf("bootstrap=%v methods=%v", settings.DNS.Bootstrap, settings.DNS.BootstrapMethods)
	}
	for _, server := range []string{"resolver.example.com", "0.0.0.0", "192.0.2.1:0", "224.0.0.1"} {
		o.dnsServers = []string{server}
		if _, err := adOptions(o); err == nil {
			t.Fatalf("invalid DNS server %q accepted", server)
		}
	}
}

func TestOptimisticDNSNeedsNoProbeZoneForSubmission(t *testing.T) {
	for _, relay := range []string{"mailgw.corp.example", "relay.external.example"} {
		t.Run(relay, func(t *testing.T) {
			settings, err := adOptions(operationOptions{commandFlags: commandFlags{
				auth: "keytab", keytab: "mailer.keytab",
				domain: "corp.example", realm: "CORP.EXAMPLE", relay: relay,
			}})
			if err != nil {
				t.Fatal(err)
			}
			if settings.DNS.QualificationPolicy != addns.QualificationOptimistic ||
				settings.DNS.RecursionProbeZone != "" || settings.DNS.Diagnostics.Enabled {
				t.Fatal("optimistic submission must not require recursion diagnostics or a probe zone")
			}
			client, err := adclient.NewAD(settings)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type fakeDirectory struct {
	t        *testing.T
	requests []adclient.SearchRequest
	entries  []adclient.Entry
	err      error
}

func attribute(name string, values ...string) adldap.Attribute {
	a := adldap.Attribute{Name: name}
	for _, value := range values {
		a.Values = append(a.Values, []byte(value))
	}
	return a
}

func (f *fakeDirectory) Query(ctx context.Context, request adclient.SearchRequest) ([]adclient.Entry, error) {
	if request.BaseDN != "" {
		return f.QueryWithOptions(ctx, request, adclient.SearchOptions{SingleNamingContext: true})
	}
	f.requests = append(f.requests, request)
	if request.BaseDN != "" || request.Scope != adclient.ScopeBaseObject || len(request.Controls) != 0 {
		f.t.Fatal("only unscoped RootDSE may use Query")
	}
	return []adclient.Entry{{Attributes: []adldap.Attribute{attribute("defaultNamingContext", "DC=corp,DC=example")}}}, nil
}

func (f *fakeDirectory) QueryWithOptions(_ context.Context, request adclient.SearchRequest, operationOptions adclient.SearchOptions) ([]adclient.Entry, error) {
	f.requests = append(f.requests, request)
	if !operationOptions.SingleNamingContext {
		f.t.Fatal("canonical-user lookup must stay in the selected naming context")
	}
	if request.BaseDN != "DC=corp,DC=example" || request.SizeLimit != 2 || request.Scope != adclient.ScopeWholeSubtree {
		f.t.Fatalf("unbounded or guessed LDAP search: %+v", request)
	}
	return f.entries, f.err
}

func (f *fakeDirectory) FindUnique(ctx context.Context, selector directory.Selector, attributes []string) (*adclient.Entry, error) {
	root, err := directory.RootDSEQuery(ctx, f)
	if err != nil {
		return nil, err
	}
	base, err := directory.SingleValue(root, "defaultNamingContext")
	if err != nil {
		return nil, err
	}
	return directory.FindUniqueQuery(ctx, f, base, selector, attributes)
}

func TestCanonicalMailUsesAuthenticatedIdentity(t *testing.T) {
	identity := kerberos.Identity{Principal: "mailer@CORP.EXAMPLE", Realm: "CORP.EXAMPLE"}
	for _, tt := range []struct {
		name    string
		entries []adclient.Entry
		err     error
		want    string
		fail    bool
	}{
		{"primary", []adclient.Entry{{Attributes: []adldap.Attribute{attribute("mail", "fallback@example.com"), attribute("proxyAddresses", "smtp:alias@example.com", "SMTP:primary@example.com")}}}, nil, "primary@example.com", false},
		{"mail", []adclient.Entry{{Attributes: []adldap.Attribute{attribute("mail", "mailer@example.com")}}}, nil, "mailer@example.com", false},
		{"absent", nil, nil, "", true},
		{"ambiguous", []adclient.Entry{{}, {}}, nil, "", true},
		{"no-mail", []adclient.Entry{{}}, nil, "", true},
		{"bad-mail", []adclient.Entry{{Attributes: []adldap.Attribute{attribute("mail", "bad\n@example.com")}}}, nil, "", true},
		{"failed-search", nil, errors.New("LDAP failed"), "", true},
		{"referral-rejected", nil, adclient.ErrReferralRejected, "", true},
		{"unsupported-control", nil, adclient.NewResultError(adclient.ResultUnavailableCriticalExtension, errors.New("critical control unsupported")), "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for i := range tt.entries {
				tt.entries[i].DN = "CN=Mailer,DC=corp,DC=example"
			}
			client := &fakeDirectory{t: t, entries: tt.entries, err: tt.err}
			got, err := mail.CanonicalMail(context.Background(), client, identity)
			if got.Address != tt.want || (err != nil) != tt.fail {
				t.Fatalf("got=%+v err=%v", got, err)
			}
			if len(client.requests) != 2 || !strings.Contains(client.requests[1].Filter, "sAMAccountName=mailer") {
				t.Fatalf("identity lookup requests=%v", client.requests)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Fatalf("search error lost: %v", err)
			}
		})
	}
}

func TestIdentityFilter(t *testing.T) {
	for _, tt := range []struct{ principal, want string }{
		{"mailer@EXAMPLE.COM", "(sAMAccountName=mailer)"},
		{"smtp/mailgw.example.com@EXAMPLE.COM", "(servicePrincipalName=smtp/mailgw.example.com)"},
		{"user*)(x@EXAMPLE.COM", `(sAMAccountName=user\2a\29\28x)`},
	} {
		fixture := &fakeDirectory{t: t}
		_, err := mail.CanonicalMail(context.Background(), fixture, kerberos.Identity{Principal: tt.principal, Realm: "EXAMPLE.COM"})
		if !errors.Is(err, directory.ErrNotFound) || len(fixture.requests) != 2 ||
			!strings.Contains(fixture.requests[1].Filter, tt.want) {
			t.Fatalf("requests=%v err=%v", fixture.requests, err)
		}
	}
	if _, err := mail.CanonicalMail(context.Background(), &fakeDirectory{t: t}, kerberos.Identity{Principal: "missing-realm", Realm: "EXAMPLE.COM"}); err == nil {
		t.Fatal("invalid identity accepted")
	}
}

var _ directory.Querier = (*fakeDirectory)(nil)
