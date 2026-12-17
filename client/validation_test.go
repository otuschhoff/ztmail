package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/kerberos"
)

type quotedMailboxSession struct {
	*fakeSession
	mailbox string
}

func (s *quotedMailboxSession) canonical(context.Context, kerberos.Identity) (directory.CanonicalMailbox, error) {
	s.canonicalCalls.Add(1)
	return directory.CanonicalMailbox{Address: s.mailbox}, nil
}

func TestLibraryQuotedMailboxWireCommands(t *testing.T) {
	for _, tc := range []struct {
		name, input, wire string
	}{
		{"space", `"a b"@corp.example`, `"a b"@corp.example`},
		{"quote", `"a\"b"@corp.example`, `"a\"b"@corp.example`},
		{"backslash", `"a\\b"@corp.example`, `"a\\b"@corp.example`},
		{"dots", `"a..b"@corp.example`, `"a..b"@corp.example`},
		{"quoted atom", `"alice"@corp.example`, "alice@corp.example"},
	} {
		for _, surface := range []string{"explicit", "headers", "canonical-self"} {
			t.Run(tc.name+"/"+surface, func(t *testing.T) {
				s := newSession()
				client := testClient(t, s)
				port, wire := server(t, "canonical")
				client.options.Port = port
				client.acquire = func(context.Context) (session, error) {
					return &quotedMailboxSession{fakeSession: s, mailbox: tc.input}, nil
				}
				message := Message{Data: []byte("Subject: test\r\n\r\n.\r\nBody.\r\n")}
				switch surface {
				case "explicit":
					message.From = tc.input
					message.Recipients = []string{tc.input}
				case "headers":
					message.Data = []byte("To: " + tc.input + "\r\nBcc: " + tc.input + "\r\nSubject: test\r\n\r\n.\r\nBody.\r\n")
				}
				original := bytes.Clone(message.Data)
				result, err := client.Send(t.Context(), message)
				if err != nil {
					t.Fatal(err)
				}
				record := <-wire
				if record.err != nil || !result.Accepted || result.From != tc.wire ||
					!reflect.DeepEqual(result.Recipients, []string{tc.wire}) {
					t.Fatalf("result=%+v peer=%v", result, record.err)
				}
				for _, command := range []string{"MAIL FROM:<" + tc.wire + ">", "RCPT TO:<" + tc.wire + ">"} {
					count := 0
					for _, actual := range record.commands {
						if actual == command {
							count++
						}
					}
					if count != 1 {
						t.Fatalf("command %q count=%d in %q", command, count, record.commands)
					}
				}
				if !bytes.Equal(message.Data, original) || bytes.Contains(record.message, []byte("Bcc:")) ||
					!bytes.Contains(record.message, []byte("From: <"+tc.wire+">")) ||
					!bytes.HasSuffix(record.message, []byte("\n.\nBody.\n")) {
					t.Fatalf("message immutability/privacy/body failed: %q", record.message)
				}
				wantLookups := int32(1)
				if surface == "explicit" {
					wantLookups = 0
				}
				if s.canonicalCalls.Load() != wantLookups || s.releases.Load() != 1 || s.contexts.Load() != 1 {
					t.Fatal("lookup/lease/context ownership changed")
				}
			})
		}
	}
}

func TestLibraryInvalidHeaderNamesFailBeforeAcquisition(t *testing.T) {
	client := testClient(t, newSession())
	client.acquire = func(context.Context) (session, error) {
		t.Fatal("invalid header acquired credentials")
		return nil, nil
	}
	for _, name := range []string{"Bcc ", "Bcc\t", "Resent-Bcc ", "Bad Name", "Bad\x00Name", "Bad\x7fName", "Bad\xffName"} {
		t.Run(name, func(t *testing.T) {
			message := Message{
				Data:       []byte(name + ": hidden@corp.example\r\n\tfolded\r\n\r\nbody\r\n"),
				Recipients: []string{"recipient@corp.example"},
			}
			result, err := client.Send(t.Context(), message)
			if err == nil || result.Accepted || !strings.Contains(err.Error(), "invalid RFC 5322 message") {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}
}

type forbiddenValidationResolver struct{ t *testing.T }

func (r forbiddenValidationResolver) LookupHost(context.Context, string) ([]netip.Addr, error) {
	r.t.Fatal("invalid message attempted DNS/SMTP work")
	return nil, nil
}

func TestLibraryInvalidQuotedMailboxesFailBeforeEffects(t *testing.T) {
	for _, auth := range []AuthMode{AuthGSSAPI, AuthMTLS, AuthMTLSExternal} {
		t.Run(string(auth), func(t *testing.T) {
			var client *Client
			if auth == AuthGSSAPI {
				client = testClient(t, newSession())
			} else {
				var err error
				client, err = New(Options{AD: testAD(t), Domain: "corp.example", Auth: auth, ClientCertificate: libraryClientCertificate(t)})
				if err != nil {
					t.Fatal(err)
				}
			}
			client.acquire = func(context.Context) (session, error) {
				t.Fatal("invalid mailbox acquired credentials")
				return nil, nil
			}
			client.resolver = forbiddenValidationResolver{t}
			for _, input := range []string{
				`"a b@corp.example`, `a b@corp.example`, `"a"suffix@corp.example`,
				`""@corp.example`, `"a b"@corp.example,other@corp.example`, "\"a\nb\"@corp.example",
			} {
				for _, surface := range []string{"sender", "recipient", "header"} {
					if surface == "header" && strings.Contains(input, ",") {
						continue
					}
					t.Run(input+"/"+surface, func(t *testing.T) {
						message := Message{
							From: "sender@corp.example", Recipients: []string{"recipient@corp.example"},
							Data: []byte("Subject: test\n\nbody\n"),
						}
						switch surface {
						case "sender":
							message.From = input
						case "recipient":
							message.Recipients = []string{input}
						case "header":
							message.Recipients = nil
							message.Data = []byte("To: " + input + "\n\nbody\n")
						}
						result, err := client.Send(t.Context(), message)
						if err == nil || result.Accepted {
							t.Fatalf("invalid %s accepted: %+v err=%v", surface, result, err)
						}
					})
				}
			}
		})
	}
}

type nilLibrarySigner struct{ crypto.Signer }

func TestLibraryConstructorRejectsTypedNilSigners(t *testing.T) {
	ad := testAD(t)
	var ecdsaKey *ecdsa.PrivateKey
	var rsaKey *rsa.PrivateKey
	var ed25519Key ed25519.PrivateKey
	var customKey *nilLibrarySigner
	for _, tc := range []struct {
		name string
		key  any
	}{{"ecdsa", ecdsaKey}, {"rsa", rsaKey}, {"ed25519", ed25519Key}, {"custom", customKey}} {
		t.Run(tc.name, func(t *testing.T) {
			certificate := libraryClientCertificate(t)
			certificate.PrivateKey = tc.key
			client, err := New(Options{AD: ad, Domain: "corp.example", Auth: AuthMTLS, ClientCertificate: certificate})
			if err == nil || client != nil {
				t.Fatalf("invalid signer accepted: client=%v err=%v", client, err)
			}
			if status := ad.Credentials().SourceStatus(); status.Pinned || len(status.Attempts) != 0 {
				t.Fatalf("invalid construction acquired credentials: %+v", status)
			}
			dns, err := ad.DNS()
			if err != nil || dns.Snapshot().Closed {
				t.Fatal("invalid construction closed borrowed AD")
			}
		})
	}
}

func TestDeliverRejectsNilContextAndNegativeTimeout(t *testing.T) {
	t.Parallel()

	var nilCtx context.Context
	if err := Deliver(nilCtx, Config{TLSMode: string(TLSOff)}, nil, nil, nil, nil); err == nil {
		t.Fatal("expected Deliver(nil, ...) to fail closed")
	}
	if err := Deliver(t.Context(), Config{TLSMode: string(TLSOff), Timeout: -time.Second}, nil, nil, nil, nil); err == nil {
		t.Fatal("expected Deliver with negative Timeout to fail closed")
	}
}

type blockingCanonicalSession struct {
	*fakeSession
	started chan struct{}
	unblock chan struct{}
	calls   atomic.Int32
}

func (s *blockingCanonicalSession) canonical(ctx context.Context, _ kerberos.Identity) (directory.CanonicalMailbox, error) {
	if s.calls.Add(1) == 1 {
		close(s.started)
	}
	select {
	case <-s.unblock:
		return directory.CanonicalMailbox{Address: "alice@corp.example"}, nil
	case <-ctx.Done():
		return directory.CanonicalMailbox{}, ctx.Err()
	}
}

func TestCoalescedCanonicalMailboxLookup(t *testing.T) {
	t.Parallel()

	c := &Client{options: Options{Timeout: 5 * time.Second}}
	sess := &blockingCanonicalSession{
		fakeSession: &fakeSession{},
		started:     make(chan struct{}),
		unblock:     make(chan struct{}),
	}
	id := kerberos.Identity{Principal: "alice@CORP.EXAMPLE", Realm: "CORP.EXAMPLE"}

	// Start 4 concurrent waiters; cancel 1 early and verify the other 3 share 1 lookup.
	cancelCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	canceledErr := make(chan error, 1)
	go func() {
		_, err := c.coalescedCanonical(cancelCtx, sess, id)
		canceledErr <- err
	}()
	<-sess.started

	const sharedWaiters = 3
	results := make(chan directory.CanonicalMailbox, sharedWaiters)
	errs := make(chan error, sharedWaiters)
	var wg sync.WaitGroup
	for range sharedWaiters {
		wg.Go(func() {
			mb, err := c.coalescedCanonical(t.Context(), sess, id)
			results <- mb
			errs <- err
		})
	}
	// Wait until all 3 shared waiters have joined the in-flight lookup before canceling the first waiter.
	for {
		c.canonicalMu.Lock()
		flight := c.canonicalFlights[canonicalKey{principal: id.Principal, realm: id.Realm}]
		waiters := 0
		if flight != nil {
			waiters = flight.waiters
		}
		c.canonicalMu.Unlock()
		if waiters == 1+sharedWaiters {
			break
		}
		time.Sleep(time.Millisecond)
	}
	// Cancel the first waiter while others remain waiting; flight must stay alive.
	cancel()
	if err := <-canceledErr; err == nil {
		t.Fatal("expected canceled waiter to receive context error")
	}
	close(sess.unblock)
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("shared waiter failed: %v", err)
		}
	}
	for mb := range results {
		if mb.Address != "alice@corp.example" {
			t.Fatalf("unexpected coalesced mailbox: %+v", mb)
		}
	}
	if got := sess.calls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced canonical lookup, got %d", got)
	}
}
