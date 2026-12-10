// Command ztmail submits messages using Kerberos or TLS client-certificate
// authentication, with policy-controlled host sendmail fallback.
package main

import (
	"context"
	"io"
	"net/netip"
	"os/user"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/hostinfo"
	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/ztmail/internal/mail"
)

type dnsOwner interface {
	mail.Resolver
	Close(context.Context) error
}

type adDNSOwner struct{ *adclient.Client }

func (o adDNSOwner) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return (mail.ADResolver{Client: o.Client}).Resolve(ctx, host) //nolint:wrapcheck // Resolver adapter preserves DNS failure receipts and SDK diagnostic text for delivery classification.
}

type commandDependencies struct {
	discoverHost func(context.Context, string) (string, string, error)
	currentUser  func() (*user.User, error)
	openTerminal func() (prompt.Terminal, error)
	attemptAD    func(context.Context, operationOptions, adclient.ADOptions) (*adSession, error)
	newDNSOwner  func(adclient.ADOptions) (dnsOwner, error)
	deliver      func(context.Context, operationOptions, []string, []byte, submissionBackend, io.Writer) error
	fallback     func(context.Context, operationOptions, []string, []byte, string, error, io.Writer) error
}

func systemDependencies() commandDependencies {
	return commandDependencies{
		discoverHost: func(ctx context.Context, override string) (string, string, error) {
			info, err := hostinfo.DiscoverHost(ctx, override)
			return info.FQDN, info.Domain, err //nolint:wrapcheck // Preserve hostinfo.ErrHostDomainUnavailable, cancellation, and validation diagnostics.
		},
		currentUser:  user.Current,
		openTerminal: prompt.OpenTerminal,
		attemptAD:    openADAttempt,
		newDNSOwner: func(settings adclient.ADOptions) (dnsOwner, error) {
			client, err := adclient.NewAD(settings)
			if err != nil {
				return nil, err //nolint:wrapcheck // The certificate-submission caller adds the DNS-only owner construction context.
			}
			return adDNSOwner{Client: client}, nil
		},
		deliver:  deliver,
		fallback: sendmailFallback,
	}
}
