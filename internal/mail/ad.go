// Package mail implements message preparation, authenticated SMTP submission
// and diagnostic reporting for ztmail.
package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/schema"
)

const (
	attrMail            = "mail"
	attrProxyAddresses  = "proxyAddresses"
	objectClassComputer = "computer"
)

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
	entry, err := client.FindUnique(ctx, selector, []string{attrMail, attrProxyAddresses, schema.AttrObjectClass})
	if err != nil {
		return CanonicalMailbox{}, err //nolint:wrapcheck // Preserve the finder's pass-through error identity and text.
	}
	address, mailErr := directory.CanonicalMail(entry)
	if !errors.Is(mailErr, directory.ErrMissingAttribute) {
		return CanonicalMailbox{
			Address:         address,
			HostWithoutMail: false,
		}, mailErr //nolint:wrapcheck // Preserve directory.CanonicalMail error identity and text.
	}
	host, err := directory.HasObjectClass(entry, objectClassComputer)
	if err != nil {
		return CanonicalMailbox{}, fmt.Errorf("host objectClass metadata: %w", err)
	}
	if host {
		return CanonicalMailbox{
			HostWithoutMail: true,
			Address:         "",
		}, nil
	}
	return CanonicalMailbox{}, mailErr //nolint:wrapcheck // Preserve directory.ErrMissingAttribute identity and text.
}

// LookupCanonicalMail optionally races mailbox reads without taking ownership of client.
// Failure to close its temporary racing view clears the mailbox and returns the cleanup error.
func LookupCanonicalMail(
	ctx context.Context,
	client *adclient.Client,
	identity kerberos.Identity,
	raceCandidates int,
) (CanonicalMailbox, error) {
	policy := adclient.SearchOptions{SingleNamingContext: true}
	if raceCandidates == 0 {
		return CanonicalMail(ctx, client.WithSearchOptions(policy), identity)
	}
	var mailbox CanonicalMailbox
	err := client.WithSingleUseRace(ctx, adclient.RaceOptions{
		Mode:                    adclient.RaceSingleUse,
		MaxCandidates:           raceCandidates,
		MaxConcurrentOperations: 1,
	}, func(ctx context.Context, racer *adclient.RaceClient) error {
		var lookupErr error
		mailbox, lookupErr = CanonicalMail(ctx, racer.WithSearchOptions(policy), identity)
		return lookupErr
	})
	if err != nil {
		return CanonicalMailbox{}, err //nolint:wrapcheck // Preserve canonical lookup, racing-view creation, and cleanup error identity.
	}
	return mailbox, nil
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
	token, more, err := kerberos.InitMutualSecContext(c.context, c.target, nil)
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
