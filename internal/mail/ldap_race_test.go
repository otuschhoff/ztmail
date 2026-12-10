package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	ldapDomainScopeControlOID = "1.2.840.113556.1.4.1339"
	ldapPagingControlOID      = "1.2.840.113556.1.4.319"
)

// These public-SDK fixtures use toy SASL contexts, not real Kerberos credentials.
type ldapRaceFixture struct {
	t              *testing.T
	owner          *adclient.Client
	locator        *discovery.Locator
	addrs          []string
	identity       kerberos.Identity
	validity       context.Context
	dials          atomic.Int32
	roots          atomic.Int32
	searches       atomic.Int32
	acquired       atomic.Int32
	released       atomic.Int32
	deleted        atomic.Int32
	hold           atomic.Bool
	entered        chan int
	release        chan struct{}
	winner         chan struct{}
	stopOnce       sync.Once
	workers        sync.WaitGroup
	winnerRows     int
	invalidDN      bool
	mailboxMissing bool
	objectClasses  []string
}

func (f *ldapRaceFixture) LookupSRV(ctx context.Context, name string) (string, []*net.SRV, error) {
	records := make([]*net.SRV, 8)
	for i := range records {
		records[i] = &net.SRV{Target: fmt.Sprintf("dc%d.example.test.", i+1), Port: 1389}
	}
	return name, records, ctx.Err()
}

func (f *ldapRaceFixture) LookupHost(ctx context.Context, name string) ([]string, error) {
	for i := range 8 {
		if strings.TrimSuffix(name, ".") == fmt.Sprintf("dc%d.example.test", i+1) {
			return []string{fmt.Sprintf("192.0.2.%d", i+1)}, ctx.Err()
		}
	}
	return nil, fmt.Errorf("unexpected LDAP hostname %q", name)
}

func (f *ldapRaceFixture) Acquire(ctx context.Context) (adclient.AuthenticationLease, error) { //nolint:ireturn // Implements the SDK lease-provider interface used by the race fixture.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.acquired.Add(1)
	return &ldapRaceLease{fixture: f}, nil
}

type ldapRaceLease struct {
	fixture  *ldapRaceFixture
	released atomic.Bool
}

func (l *ldapRaceLease) Identity() (adclient.AuthenticationIdentity, error) {
	return adclient.AuthenticationIdentity{
		Principal: l.fixture.identity.Principal, Realm: l.fixture.identity.Realm, Generation: 1,
	}, nil
}
func (l *ldapRaceLease) Context() context.Context { return l.fixture.validity }
func (l *ldapRaceLease) Release() {
	if !l.released.CompareAndSwap(false, true) {
		l.fixture.t.Error("LDAP operation grant released twice")
	}
	l.fixture.released.Add(1)
}

func (l *ldapRaceLease) NewSecurityContext(ctx context.Context, spn string, state *tls.ConnectionState) (adldap.SecurityContext, error) { //nolint:ireturn // Implements the SDK authentication-lease interface.
	host := strings.TrimSuffix(strings.TrimPrefix(spn, "ldap/"), "@EXAMPLE.TEST")
	if state == nil || !state.HandshakeComplete || state.ServerName != host || len(state.VerifiedChains) == 0 {
		return nil, errors.New("LDAP context did not receive verified TLS state")
	}
	return &ldapRaceContext{fixture: l.fixture}, ctx.Err()
}

type ldapRaceContext struct {
	adldap.SecurityContext
	fixture *ldapRaceFixture
	step    int
	deleted atomic.Bool
}

func (c *ldapRaceContext) InitSecContextWithOptions(_ string, input []byte, options []int) ([]byte, bool, error) {
	if !slices.Contains(options, 2) {
		return nil, false, errors.New("LDAP context omitted mutual authentication")
	}
	c.step++
	if c.step == 1 && len(input) == 0 {
		return []byte("init"), true, nil
	}
	if c.step == 2 && string(input) == "mutual" {
		return nil, false, nil
	}
	return nil, false, errors.New("unexpected LDAP context continuation")
}

func (c *ldapRaceContext) InitSecContext(spn string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(spn, input, []int{2})
}

func (c *ldapRaceContext) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	if string(input) != "layers" || authzid != "" {
		return nil, errors.New("unexpected LDAP SASL offer")
	}
	return []byte("selected"), nil
}
func (c *ldapRaceContext) ConfirmBind() error { return nil }
func (c *ldapRaceContext) DeleteSecContext() error {
	if !c.deleted.CompareAndSwap(false, true) {
		return errors.New("LDAP context deleted twice")
	}
	c.fixture.deleted.Add(1)
	return nil
}

// bridgeStartTLS accepts one LDAP StartTLS ExtendedRequest on clientSide,
// replies with a success ExtendedResponse, and then splices the upgraded TLS
// stream directly to an adtest.Server's loopback TCP listener (which speaks LDAPS).
func (f *ldapRaceFixture) bridgeStartTLS(ctx context.Context, addr string) (net.Conn, error) {
	clientSide, shimSide := net.Pipe()
	f.workers.Go(func() {
		defer closeMailTest(f.t, shimSide)
		msgID, ok := readStartTLSRequest(shimSide)
		if !ok {
			return
		}
		reply := []byte{
			0x30, 0x0c,
			0x02, 0x01, msgID,
			0x78, 0x07,
			0x0a, 0x01, 0x00,
			0x04, 0x00,
			0x04, 0x00,
		}
		if _, err := shimSide.Write(reply); err != nil {
			return
		}
		var dialer net.Dialer
		backend, err := dialer.DialContext(context.WithoutCancel(ctx), "tcp", addr)
		if err != nil {
			return
		}
		defer closeMailTest(f.t, backend)
		var wg sync.WaitGroup
		wg.Go(func() {
			_, _ = io.Copy(backend, shimSide)
			_ = backend.Close()
			_ = shimSide.Close()
		})
		_, _ = io.Copy(shimSide, backend)
		_ = shimSide.Close()
		_ = backend.Close()
		wg.Wait()
	})
	return clientSide, nil
}

func readStartTLSRequest(r io.Reader) (byte, bool) {
	var tag [1]byte
	if _, err := io.ReadFull(r, tag[:]); err != nil || tag[0] != 0x30 {
		return 0, false
	}
	length, ok := readBERLength(r)
	if !ok || length < 5 || length > 1024 {
		return 0, false
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, false
	}
	// Expect INTEGER (1-byte msgID) followed by [APPLICATION 23] ExtendedRequest.
	if body[0] != 0x02 || body[1] != 0x01 || body[3] != 0x77 {
		return 0, false
	}
	return body[2], true
}

func readBERLength(r io.Reader) (int, bool) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, false
	}
	if first[0] < 0x80 {
		return int(first[0]), true
	}
	n := int(first[0] & 0x7f)
	if n == 0 || n > 4 {
		return 0, false
	}
	var buf [4]byte
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, false
	}
	length := 0
	for i := range n {
		length = (length << 8) | int(buf[i])
	}
	return length, true
}

func (f *ldapRaceFixture) handleSearch(ctx context.Context, index int, q adtest.SearchQuery) adtest.SearchReply {
	base := fmt.Sprintf("DC=lane%d,DC=test", index)
	if f.invalidDN {
		base = "not a DN"
	}
	root := q.BaseDN == ""
	scoped := 0
	for _, control := range q.Controls {
		if control.OID == ldapDomainScopeControlOID {
			scoped++
			if !control.Criticality || len(control.Value) != 0 {
				f.t.Error("LDAP naming-context protection changed")
			}
		}
		if root && control.OID == ldapPagingControlOID {
			f.t.Error("RootDSE requested paging")
		}
	}
	if root {
		f.roots.Add(1)
		if scoped != 0 || q.Scope != adclient.ScopeBaseObject {
			f.t.Error("RootDSE was scoped")
		}
		return adtest.SearchReply{
			Entries: []adldap.Entry{adtest.NewEntry("", map[string][]string{
				schema.RootDSEDefaultNamingContext: {base},
			})},
		}
	}
	f.searches.Add(1)
	name, _, _ := strings.Cut(f.identity.Principal, "@")
	attribute := "sAMAccountName"
	if strings.Contains(name, "/") {
		attribute = "servicePrincipalName"
	}
	expected := "(&(objectClass=user)(|(userPrincipalName=" + adclient.EscapeFilter(f.identity.Principal) +
		")(" + attribute + "=" + adclient.EscapeFilter(name) + ")))"
	if scoped != 1 || q.BaseDN != base || q.Filter != expected ||
		q.SizeLimit != 2 || !reflect.DeepEqual(q.Attributes, []string{"mail", "proxyAddresses", "objectClass"}) {
		f.t.Errorf("LDAP lookup escaped its candidate/policy: base=%q filter=%q scoped=%d attributes=%v",
			q.BaseDN, q.Filter, scoped, q.Attributes)
	}
	f.entered <- index
	if f.hold.Load() {
		f.waitForSearchRelease(ctx, index)
	}
	count := 1
	if index == 0 {
		count = f.winnerRows
	}
	entries := make([]adldap.Entry, 0, count)
	for row := range count {
		dn := fmt.Sprintf("CN=User%d,%s", row, base)
		if f.mailboxMissing {
			entries = append(entries, adtest.NewEntry(dn, map[string][]string{
				schema.AttrObjectClass: f.objectClasses,
			}))
		} else {
			entries = append(entries, adtest.NewEntry(dn, map[string][]string{
				"proxyAddresses": {"SMTP:alice@example.test"},
			}))
		}
	}
	return adtest.SearchReply{Entries: entries}
}

func (f *ldapRaceFixture) waitForSearchRelease(ctx context.Context, index int) {
	if index == 0 {
		select {
		case <-f.winner:
		case <-f.release:
		case <-ctx.Done():
		}
		return
	}
	select {
	case <-f.release:
	case <-ctx.Done():
	}
}

func newLDAPRaceFixture(t *testing.T, principal string) *ldapRaceFixture {
	t.Helper()
	f := &ldapRaceFixture{
		t: t, identity: kerberos.Identity{Principal: principal, Realm: "EXAMPLE.TEST"},
		entered: make(chan int, 16), release: make(chan struct{}), winner: make(chan struct{}), winnerRows: 1,
	}
	var caBundle bytes.Buffer
	f.addrs = make([]string, 8)
	for i := range 8 {
		index := i
		srv := adtest.New(t, adtest.Options{
			DNSNames: []string{fmt.Sprintf("dc%d.example.test", index+1)},
			SearchHandler: func(ctx context.Context, q adtest.SearchQuery) adtest.SearchReply {
				return f.handleSearch(ctx, index, q)
			},
		})
		f.addrs[index] = srv.Listen()
		caBundle.Write(srv.CACertPEM())
	}
	trust, err := adclient.NewTrustFromPEM(adclient.TrustPolicy{}, caBundle.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	validity, cancel := context.WithCancel(context.Background())
	f.validity = validity
	f.locator, err = discovery.New(discovery.Options{Domain: "example.test", Resolver: f})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	f.owner, err = adclient.New(adclient.Options{
		Locator: f.locator, Authentication: f, Realm: "EXAMPLE.TEST",
		Trust: trust, Protection: "tls", DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			target, addressErr := netip.ParseAddrPort(address)
			if addressErr != nil {
				return nil, fmt.Errorf("invalid fixture address %q: %w", address, addressErr)
			}
			if contextErr := ctx.Err(); contextErr != nil {
				return nil, contextErr
			}
			if network != "tcp" || target.Port() != 1389 {
				return nil, fmt.Errorf("unexpected fixture dial %s %q", network, address)
			}
			index, addressErr := strconv.Atoi(strings.TrimPrefix(target.Addr().String(), "192.0.2."))
			if addressErr != nil || index < 1 || index > 8 {
				return nil, fmt.Errorf("unexpected fixture target %q", address)
			}
			f.dials.Add(1)
			return f.bridgeStartTLS(ctx, f.addrs[index-1])
		},
	})
	if err != nil {
		cancel()
		if closeErr := f.locator.Close(context.Background()); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.stopOnce.Do(func() { close(f.release) })
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := f.owner.Close(cleanup); err != nil {
			t.Error(err)
		}
		if err := f.locator.Close(cleanup); err != nil {
			t.Error(err)
		}
		cancel()
		f.workers.Wait()
	})
	return f
}

func TestCanonicalLDAPRaceCompleteEightDCLookup(t *testing.T) {
	for _, principal := range []string{"Alice@Example.TEST", "smtp/relay@Example.TEST"} {
		f := newLDAPRaceFixture(t, principal)
		f.hold.Store(true)
		type lookupOutcome struct {
			address string
			err     error
		}
		done := make(chan lookupOutcome, 1)
		go func() {
			address, err := LookupCanonicalMail(t.Context(), f.owner, f.identity, 8)
			done <- lookupOutcome{address.Address, err}
		}()
		var seen [8]bool
		for range 8 {
			select {
			case index := <-f.entered:
				if seen[index] {
					t.Fatalf("DC candidate %d was raced more than once", index)
				}
				seen[index] = true
			case result := <-done:
				t.Fatalf("race ended before eight complete candidate lookups: %+v", result)
			case <-time.After(5 * time.Second):
				t.Fatal("eight LDAP candidates did not start immediately")
			}
		}
		close(f.winner)
		var result lookupOutcome
		select {
		case result = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("successful election waited for blocked peer responses")
		}
		if result.err != nil || result.address != "alice@example.test" ||
			f.dials.Load() != 8 || f.roots.Load() != 8 || f.searches.Load() != 8 ||
			f.acquired.Load() != 1 || f.released.Load() != 1 || f.deleted.Load() != 8 {
			t.Fatalf("LDAP racing or single-use ownership mismatch: %+v dials=%d roots=%d searches=%d grants=%d/%d contexts=%d",
				result, f.dials.Load(), f.roots.Load(), f.searches.Load(), f.acquired.Load(), f.released.Load(), f.deleted.Load())
		}
		if f.locator.Inventory().Closed || f.validity.Err() != nil {
			t.Fatal("mail lookup closed a borrowed owner")
		}
	}
}

func TestCanonicalLDAPRaceFirstCompleteNegativeWins(t *testing.T) {
	for _, tt := range []struct {
		name string
		rows int
		want error
	}{
		{"empty", 0, directory.ErrNotFound},
		{"ambiguous", 2, directory.ErrAmbiguous},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newLDAPRaceFixture(t, "alice@EXAMPLE.TEST")
			f.winnerRows = tt.rows
			f.hold.Store(true)
			done := make(chan error, 1)
			go func() {
				address, err := LookupCanonicalMail(t.Context(), f.owner, f.identity, 8)
				if address != (CanonicalMailbox{}) {
					t.Errorf("negative election returned a mailbox: %+v", address)
				}
				done <- err
			}()
			for range 8 {
				select {
				case <-f.entered:
				case err := <-done:
					t.Fatalf("race ended before candidates reached their user lookup: %v", err)
				case <-time.After(5 * time.Second):
					t.Fatal("LDAP candidates did not enter")
				}
			}
			close(f.winner)
			select {
			case err := <-done:
				if !errors.Is(err, tt.want) || f.deleted.Load() != 8 || f.released.Load() != 1 {
					t.Fatalf("negative election or loser cleanup failed: %v contexts=%d grants=%d",
						err, f.deleted.Load(), f.released.Load())
				}
			case <-time.After(5 * time.Second):
				t.Fatal("race waited for favorable replicas or blocked peer responses")
			}
			if f.locator.Inventory().Closed || f.validity.Err() != nil {
				t.Fatal("negative lookup closed a borrowed owner")
			}
		})
	}
}

func TestCanonicalLDAPRaceCancellationPreservesOwner(t *testing.T) {
	f := newLDAPRaceFixture(t, "alice@EXAMPLE.TEST")
	f.hold.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		address, err := LookupCanonicalMail(ctx, f.owner, f.identity, 8)
		if address != (CanonicalMailbox{}) {
			t.Errorf("canceled race returned a mailbox: %+v", address)
		}
		done <- err
	}()
	for range 8 {
		select {
		case <-f.entered:
		case err := <-done:
			t.Fatalf("race ended before caller cancellation: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("LDAP candidates did not enter")
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || f.deleted.Load() != 8 || f.released.Load() != 1 {
			t.Fatalf("cancellation did not drain SDK work: %v contexts=%d grants=%d",
				err, f.deleted.Load(), f.released.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled race waited for peer responses")
	}
	f.stopOnce.Do(func() { close(f.release) })
	f.workers.Wait()
	f.hold.Store(false)
	address, err := LookupCanonicalMail(t.Context(), f.owner, f.identity, 0)
	if err != nil || address.Address != "alice@example.test" || f.validity.Err() != nil || f.locator.Inventory().Closed {
		t.Fatalf("cancellation invalidated the borrowed owner: %+v %v", address, err)
	}
}

func TestCanonicalLDAPRaceInvalidInputsAvoidIO(t *testing.T) {
	for _, tt := range []struct {
		principal  string
		candidates int
	}{
		{"alice@OTHER.TEST", 8},
		{"alice @EXAMPLE.TEST", 8},
		{"alice@EXAMPLE.TEST", -1},
		{"alice@EXAMPLE.TEST", 9},
	} {
		f := newLDAPRaceFixture(t, tt.principal)
		address, err := LookupCanonicalMail(t.Context(), f.owner, f.identity, tt.candidates)
		if err == nil || address != (CanonicalMailbox{}) || f.dials.Load() != 0 || f.acquired.Load() != 0 {
			t.Fatalf("invalid lookup performed I/O: %+v mailbox=%+v err=%v dials=%d grants=%d",
				tt, address, err, f.dials.Load(), f.acquired.Load())
		}
	}
}

func TestCanonicalLDAPHostMailboxMissingInOrdinaryAndRacedReads(t *testing.T) {
	for _, candidates := range []int{0, 8} {
		for _, computer := range []bool{false, true} {
			t.Run(fmt.Sprintf("candidates-%d/computer-%t", candidates, computer), func(t *testing.T) {
				f := newLDAPRaceFixture(t, "SNEU1-AL04$@EXAMPLE.TEST")
				f.mailboxMissing = true
				f.objectClasses = []string{"top", "person", "user"}
				if computer {
					f.objectClasses = append(f.objectClasses, "computer")
				}
				result, err := LookupCanonicalMail(t.Context(), f.owner, f.identity, candidates)
				if computer {
					if err != nil || result != (CanonicalMailbox{HostWithoutMail: true}) {
						t.Fatalf("host mailbox absence failed the complete lookup: %+v %v", result, err)
					}
				} else if !errors.Is(err, directory.ErrMissingAttribute) || result != (CanonicalMailbox{}) {
					t.Fatalf("a dollar-suffixed user bypassed required mail: %+v %v", result, err)
				}
				if f.searches.Load() == 0 || f.locator.Inventory().Closed || f.validity.Err() != nil ||
					f.acquired.Load() != f.released.Load() {
					t.Fatalf("lookup was skipped or changed owner/grant lifetime: searches=%d grants=%d/%d",
						f.searches.Load(), f.acquired.Load(), f.released.Load())
				}
			})
		}
	}
}

func TestCanonicalLDAPOrdinaryReadAndInvalidRoot(t *testing.T) {
	for _, tt := range []struct {
		invalid    bool
		candidates int
	}{{false, 0}, {true, 0}, {true, 8}} {
		f := newLDAPRaceFixture(t, "alice@EXAMPLE.TEST")
		f.invalidDN = tt.invalid
		address, err := LookupCanonicalMail(t.Context(), f.owner, f.identity, tt.candidates)
		if tt.invalid {
			if err == nil || f.searches.Load() != 0 {
				t.Fatalf("invalid RootDSE reached the user search: %+v %v", address, err)
			}
		} else if err != nil || address.Address != "alice@example.test" || f.dials.Load() != 1 {
			t.Fatalf("ordinary LDAP selection changed: %+v %v dials=%d", address, err, f.dials.Load())
		}
		if f.locator.Inventory().Closed || f.validity.Err() != nil {
			t.Fatal("ordinary lookup closed its owner")
		}
	}
}
