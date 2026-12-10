package main

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/ztmail/internal/mail"
)

func resolveTarget(o commandFlags, host, domain string) (commandFlags, error) {
	o.domain = domain
	if o.realm == "" && o.authMethod == authGSSAPI {
		o.realm = strings.ToUpper(domain)
	}
	if strings.ContainsAny(o.realm, "\r\n\x00 /@") {
		return o, errors.New("invalid Kerberos realm")
	}
	if o.relay == "" {
		o.relay = "mailgw." + domain
	}
	var err error
	o.relay, err = mail.DNSName(o.relay)
	if err != nil {
		return o, fmt.Errorf("invalid --relay: %w", err)
	}
	if o.hello == "" {
		o.hello = host
	}
	if o.hello, err = mail.DNSName(o.hello); err != nil {
		return o, fmt.Errorf("invalid --hostname: %w", err)
	}
	if o.spn == "" && o.authMethod == authGSSAPI {
		o.spn = "smtp/" + o.relay
	}
	if strings.ContainsAny(o.spn, "\r\n\x00") {
		return o, errors.New("invalid service principal")
	}
	return o, nil
}

func parseDNSServers(servers []string) ([]netip.AddrPort, error) {
	endpoints, err := addns.ParseBootstrap(servers)
	if err != nil {
		return nil, fmt.Errorf("--dns-server: %w", err)
	}
	return endpoints, nil
}
