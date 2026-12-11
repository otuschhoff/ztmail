// Package mail implements message preparation, authenticated SMTP submission
// and diagnostic reporting for ztmail.
package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/kerberos"
)

// ADBackend borrows an AD client for DNS and a credential lease for GSSAPI.
// The owner must keep both alive until submission and security-context cleanup end.
type ADBackend struct {
	Client *adclient.Client
	Lease  *kerberos.Lease
}

// LookupHost returns addresses from the borrowed AD client's DNS service.
func (s *ADBackend) LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return s.Client.LookupHost(ctx, host) //nolint:wrapcheck // Preserve the SDK resolver's error and result shapes.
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
