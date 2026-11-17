// Package mail implements message preparation, authenticated SMTP submission
// and diagnostic reporting for ztmail.
package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/kerberos"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/gokrb5/v8/iana/flags"
)

const ldapCleanupTimeout = 5 * time.Second

// ADBackend borrows an AD client for DNS and a credential lease for GSSAPI.
// The owner must keep both alive until submission and security-context cleanup end.
type ADBackend struct {
	Client *adclient.Client
	Lease  *kerberos.Lease
}

// ADResolver borrows an AD client for DNS without requiring a credential lease.
type ADResolver struct {
	Client *adclient.Client
}

// Resolve uses the borrowed client's DNS policy without acquiring GSSAPI credentials.
func (s ADResolver) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return (&ADBackend{
		Client: s.Client,
		Lease:  nil,
	}).Resolve(ctx, host)
}

// CanonicalMailbox carries a canonical AD address or identifies a computer
// account without mail, distinguishing that outcome from a failed lookup.
type CanonicalMailbox struct {
	Address         string
	HostWithoutMail bool
}

// CanonicalMail reads the identity's canonical AD mailbox, distinguishing computer accounts without mail.
func CanonicalMail(
	ctx context.Context,
	client directory.UniqueFinder,
	identity kerberos.Identity,
) (CanonicalMailbox, error) {
	selector, err := directory.UserByPrincipal(identity.Principal, identity.Realm)
	if err != nil {
		return CanonicalMailbox{}, err //nolint:wrapcheck // Preserve the directory selector's pass-through error identity and text.
	}
	entry, err := client.FindUnique(ctx, selector, []string{"mail", "proxyAddresses", "objectClass"})
	if err != nil {
		return CanonicalMailbox{}, err //nolint:wrapcheck // Preserve the finder's pass-through error identity and text.
	}
	address, mailErr := directory.CanonicalMail(entry)
	if errors.Is(mailErr, directory.ErrInvalidMail) {
		address, mailErr = canonicalQuotedMail(entry)
	}
	if !errors.Is(mailErr, directory.ErrMissingAttribute) {
		return CanonicalMailbox{
			Address:         address,
			HostWithoutMail: false,
		}, mailErr
	}
	host, err := directoryComputer(entry)
	if err != nil {
		return CanonicalMailbox{}, fmt.Errorf("host objectClass metadata: %w", err)
	}
	if host {
		return CanonicalMailbox{
			HostWithoutMail: true,
			Address:         "",
		}, nil
	}
	return CanonicalMailbox{}, mailErr
}

// SDK v0.8.3 rejects quoted local-parts. Extend only that validation boundary,
// retaining its primary/fallback selection and strict attribute/alias policy.
func canonicalQuotedMail(entry *adldap.Entry) (string, error) {
	if entry == nil {
		return "", directory.ErrMalformed
	}
	proxies, err := quotedMailProxies(entry)
	if err != nil {
		return "", err
	}
	primary, err := quotedPrimaryMail(proxies)
	if err != nil {
		return "", err
	}
	fallback, err := directory.SingleValue(entry, "mail")
	if err == nil {
		fallback, err = directoryMailboxSpec(fallback)
	}
	if err != nil && !errors.Is(err, directory.ErrMissingAttribute) {
		return "", err
	}
	if primary != "" {
		return primary, nil
	}
	return fallback, err
}

func quotedMailProxies(entry *adldap.Entry) ([][]byte, error) {
	var proxies [][]byte
	found := false
	for _, attribute := range entry.Attributes {
		name, _, optioned := strings.Cut(attribute.Name, ";")
		if !strings.EqualFold(name, "proxyAddresses") {
			continue
		}
		if optioned {
			return nil, directory.ErrIncompleteAttribute
		}
		if found {
			return nil, directory.ErrAmbiguousAttribute
		}
		found, proxies = true, attribute.Values
	}
	return proxies, nil
}

func quotedPrimaryMail(proxies [][]byte) (string, error) {
	primary := ""
	for _, value := range proxies {
		proxy, err := validatedSMTPProxy(value)
		if err != nil {
			return "", err
		}
		if proxy == "" {
			continue
		}
		address, err := directoryMailboxSpec(proxy[5:])
		if err != nil {
			return "", err
		}
		if proxy[:5] != "SMTP:" {
			continue
		}
		if primary != "" {
			return "", directory.ErrAmbiguousAttribute
		}
		primary = address
	}
	return primary, nil
}

func validatedSMTPProxy(value []byte) (string, error) {
	proxy := string(value)
	if proxy == "" || !utf8.Valid(value) || strings.ContainsAny(proxy, "\r\n\x00") {
		return "", directory.ErrInvalidMail
	}
	if len(proxy) < 5 || !strings.EqualFold(proxy[:5], "smtp:") {
		return "", nil
	}
	if proxy[:5] != "SMTP:" && proxy[:5] != "smtp:" {
		return "", directory.ErrInvalidMail
	}
	return proxy, nil
}

func directoryMailboxSpec(value string) (string, error) {
	if value == "" || len(value) > 254 {
		return "", directory.ErrInvalidMail
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 32 || value[i] > 126 {
			return "", directory.ErrInvalidMail
		}
	}
	address, err := bareMailboxSpec(value)
	if err != nil {
		return "", fmt.Errorf("%w: %w", directory.ErrInvalidMail, err)
	}
	return address, nil
}

func directoryComputer(entry *adldap.Entry) (bool, error) {
	host, found := false, false
	for _, attribute := range entry.Attributes {
		name, _, optioned := strings.Cut(attribute.Name, ";")
		if !strings.EqualFold(name, "objectClass") {
			continue
		}
		if optioned {
			return false, directory.ErrIncompleteAttribute
		}
		if found {
			return false, directory.ErrAmbiguousAttribute
		}
		found = true
		for _, value := range attribute.Values {
			if len(value) == 0 || !utf8.Valid(value) || strings.ContainsAny(string(value), "\x00\r\n") {
				return false, directory.ErrMalformed
			}
			host = host || strings.EqualFold(string(value), "computer")
		}
	}
	return host, nil
}

// LookupCanonicalMail optionally races mailbox reads without taking ownership of client.
// Failure to close its temporary racing view clears the mailbox and returns the cleanup error.
//
//nolint:nonamedreturns // Deferred racing-view cleanup must invalidate the mailbox and join errors.
func LookupCanonicalMail(
	ctx context.Context,
	client *adclient.Client,
	identity kerberos.Identity,
	raceCandidates int,
) (mailbox CanonicalMailbox, err error) {
	policy := adclient.SearchOptions{SingleNamingContext: true}
	if raceCandidates == 0 {
		return CanonicalMail(ctx, client.WithSearchOptions(policy), identity)
	}
	racer, err := client.WithRacing(adclient.RaceOptions{
		Mode: adclient.RaceSingleUse, MaxCandidates: raceCandidates, MaxConcurrentOperations: 1,
	})
	if err != nil {
		return CanonicalMailbox{}, fmt.Errorf("create LDAP racing view: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), ldapCleanupTimeout)
		defer cancel()
		if closeErr := racer.Close(cleanup); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close LDAP racing view: %w", closeErr))
			mailbox = CanonicalMailbox{
				Address:         "",
				HostWithoutMail: false,
			}
		}
	}()
	return CanonicalMail(ctx, racer.WithSearchOptions(policy), identity)
}

// Resolve returns addresses from the borrowed AD client's DNS service.
func (s *ADBackend) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	dns, err := s.Client.DNS()
	if err != nil {
		return nil, err //nolint:wrapcheck // This borrowed-client adapter preserves SDK errors unchanged.
	}
	result, err := dns.LookupHost(ctx, host)
	return result.Addresses, err //nolint:wrapcheck // Preserve the SDK resolver's error and result shapes.
}

// NewSecurityContext creates an SPN-bound GSSAPI context using the supplied TLS channel binding.
// The caller owns the returned context and must close it.
//
//nolint:ireturn // Implements Backend's owned security-context contract.
func (s *ADBackend) NewSecurityContext(
	ctx context.Context,
	spn string,
	state *tls.ConnectionState,
) (SecurityContext, error) {
	security, err := s.Lease.NewSecurityContextWithTLS(ctx, spn, state)
	if err != nil {
		return nil, err //nolint:wrapcheck // Backend delegates provider errors without altering their identity or text.
	}
	return &adSecurityContext{context: security, target: spn}, nil
}

type adSecurityContext struct {
	context kerberos.SecurityContext
	target  string
}

func (c *adSecurityContext) Start() ([]byte, error) {
	token, more, err := c.context.InitSecContextWithOptions(c.target, nil, []int{flags.APOptionMutualRequired})
	if err == nil && !more {
		return nil, errors.New("AD context completed before mutual authentication")
	}
	return token, err //nolint:wrapcheck // SecurityContext preserves the provider's token/error contract.
}

func (c *adSecurityContext) Step(input []byte) ([]byte, bool, error) {
	token, more, err := c.context.InitSecContext(c.target, input)
	return token, !more, err //nolint:wrapcheck // SecurityContext preserves the provider's token/error contract.
}

func (c *adSecurityContext) Negotiate(input []byte) ([]byte, error) {
	return c.context.NegotiateSaslAuth(input, "") //nolint:wrapcheck // Preserve SASL provider errors at this interface adapter.
}

func (c *adSecurityContext) Close() error {
	return c.context.DeleteSecContext() //nolint:wrapcheck // Cleanup callers retain the original provider error for joining and inspection.
}

func (c *adSecurityContext) TicketMetadata() kerberos.TicketMetadata {
	return kerberos.SecurityContextTicketMetadata(c.context)
}
