package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/ztmail/internal/mail"
)

func TestCanonicalMailReport(t *testing.T) {
	lookupErr := errors.New("directory lookup failed")
	writeErr := errors.New("canonical report failed")
	for _, test := range []struct {
		name        string
		mailbox     directory.CanonicalMailbox
		lookupErr   error
		outputError bool
		wantDetail  string
	}{
		{name: "mailbox", mailbox: directory.CanonicalMailbox{Address: "alice@corp.example"}, wantDetail: `principal="alice@CORP.EXAMPLE" mail="alice@corp.example"`},
		{name: "host-without-mail", mailbox: directory.CanonicalMailbox{IsComputer: true}, wantDetail: "authenticated host credentials retained"},
		{name: "lookup-failure", lookupErr: lookupErr, wantDetail: lookupErr.Error()},
		{name: "host-lookup-failure", mailbox: directory.CanonicalMailbox{IsComputer: true}, lookupErr: lookupErr, wantDetail: lookupErr.Error()},
		{name: "output-failure", mailbox: directory.CanonicalMailbox{Address: "alice@corp.example"}, outputError: true},
		{name: "lookup-and-output-failure", lookupErr: lookupErr, outputError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			report := newTestReport(&output, true)
			if test.outputError {
				report = newTestReport(credentialStageWriter{failAt: "Canonical AD mail lookup", err: writeErr}, true)
			}
			session := &adSession{identity: kerberos.Identity{Principal: "alice@CORP.EXAMPLE"}}
			err := session.recordCanonicalMail(operationOptions{report: report}, test.mailbox, test.lookupErr)
			if session.mail != test.mailbox.Address || session.hostWithoutMail != test.mailbox.IsComputer {
				t.Fatal("canonical mailbox state changed")
			}
			assertCanonicalMailResult(t, err, test.lookupErr, writeErr, test.outputError)
			if !test.outputError && !strings.Contains(output.String(), test.wantDetail) {
				t.Fatalf("canonical report lost %q: %s", test.wantDetail, &output)
			}
			if test.lookupErr != nil && !test.outputError {
				want := "canonical AD mail for alice@CORP.EXAMPLE (a sender override does not supply an authenticated own-recipient address): " +
					errADNonCredentialFailure.Error() + ": " + lookupErr.Error()
				if err.Error() != want {
					t.Fatalf("canonical error text changed: %q, want %q", err.Error(), want)
				}
			}
		})
	}
}

func assertCanonicalMailResult(t *testing.T, err, lookupErr, writeErr error, outputError bool) {
	t.Helper()
	wantError := lookupErr != nil || outputError
	if (err != nil) != wantError || errors.Is(err, errADNonCredentialFailure) != wantError {
		t.Fatalf("wrong canonical failure classification: %v", err)
	}
	if lookupErr != nil && !errors.Is(err, lookupErr) {
		t.Fatalf("canonical lookup cause lost: %v", err)
	}
	if errors.Is(err, writeErr) != outputError || errors.Is(err, mail.ErrOutputFailed) != outputError {
		t.Fatalf("wrong canonical output classification: %v", err)
	}
}

func TestCanonicalMailSenderOverrideSkipsLookup(t *testing.T) {
	var output bytes.Buffer
	report := newTestReport(&output, true)
	session := &adSession{mail: "retained@corp.example"}
	o := operationOptions{commandFlags: commandFlags{from: "override@corp.example"}, report: report}
	if err := session.lookupCanonicalMail(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	if session.mail != "retained@corp.example" || !strings.Contains(output.String(), "configured sender override; LDAP lookup is not required") {
		t.Fatalf("sender override did not skip the nil AD client: %s", &output)
	}
}

func TestCanonicalMailLookupClosedClient(t *testing.T) {
	for _, noRace := range []bool{false, true} {
		t.Run(map[bool]string{false: "racing", true: "single"}[noRace], func(t *testing.T) {
			o := operationOptions{commandFlags: commandFlags{
				domain: "corp.example", realm: "CORP.EXAMPLE",
				from: "override@corp.example", ldapRaceCandidates: 1, noLDAPRace: noRace,
			}, needOwnMail: true}
			settings, err := adOptionsForCredentials(o, kerberos.Options{
				Source: kerberos.SourceCCache, CCache: filepath.Join(t.TempDir(), "absent-cache"),
				Principal: "alice@CORP.EXAMPLE", Realm: o.realm,
			})
			if err != nil {
				t.Fatal(err)
			}
			client, err := adclient.NewAD(settings)
			if err != nil {
				t.Fatal(err)
			}
			if closeErr := client.Close(t.Context()); closeErr != nil {
				t.Fatal(closeErr)
			}
			session := &adSession{client: client, identity: kerberos.Identity{Principal: "alice@CORP.EXAMPLE"}}
			err = session.lookupCanonicalMail(t.Context(), o)
			if !errors.Is(err, errADNonCredentialFailure) || !strings.Contains(err.Error(), "canonical AD mail for alice@CORP.EXAMPLE") {
				t.Fatalf("own-recipient lookup failure was skipped or lost context: %v", err)
			}
			if session.mail != "" || session.hostWithoutMail {
				t.Fatal("failed directory lookup retained a canonical mailbox")
			}
		})
	}
}
