package main

import (
	"fmt"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/ztmail/client"
)

func resolveTarget(o commandFlags, host, domain string) (commandFlags, error) {
	hostname := o.hello
	if hostname == "" {
		hostname = host
	}
	resolved, err := client.ResolveTarget(client.Target{
		Auth:     client.AuthMode(o.authMethod),
		Domain:   domain,
		Realm:    o.realm,
		Relay:    o.relay,
		Hostname: hostname,
		SPN:      o.spn,
	})
	if err != nil {
		return o, err //nolint:wrapcheck // Preserve client.ResolveTarget validation diagnostics.
	}
	o.domain = resolved.Domain
	o.realm = resolved.Realm
	o.relay = resolved.Relay
	o.hello = resolved.Hostname
	o.spn = resolved.SPN
	return o, nil
}

func validateDNSServers(servers []string) error {
	if _, err := addns.ParseBootstrap(servers); err != nil {
		return fmt.Errorf("--dns-server: %w", err)
	}
	return nil
}
