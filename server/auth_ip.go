package server

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/ad/dns"
)

// IPRule authorizes SMTP submissions from peer IP addresses matching Prefixes.
// Matching always uses the TCP peer's [netip.Addr], never EHLO or headers.
type IPRule struct {
	// Name identifies the rule in Identity.MatchedRule and structured logs.
	Name string
	// Prefixes lists allowed IP/CIDR ranges (e.g. 10.0.0.5/32 or 192.0.2.0/24).
	Prefixes []netip.Prefix
	// RequireTLS rejects submissions from this rule unless TLS is active.
	RequireTLS bool
	// AllowedSenderDomains optionally restricts MAIL FROM domains for this rule
	// (case-insensitive, e.g. "example.com"). Empty allows any valid sender.
	AllowedSenderDomains []string
}

type compiledIPRule struct {
	name          string
	prefixes      []netip.Prefix
	requireTLS    bool
	senderDomains []string
}

type ipMatcher struct {
	rules []compiledIPRule
}

func compileIPRules(rules []IPRule) (*ipMatcher, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	compiled := make([]compiledIPRule, 0, len(rules))
	for i, rule := range rules {
		entry, err := compileSingleIPRule(i, rule)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, entry)
	}
	return &ipMatcher{rules: compiled}, nil
}

func compileSingleIPRule(index int, rule IPRule) (compiledIPRule, error) {
	if len(rule.Prefixes) == 0 {
		return compiledIPRule{}, fmt.Errorf("IP allowlist rule %d (%q) requires at least one prefix", index, rule.Name)
	}
	prefixes := make([]netip.Prefix, 0, len(rule.Prefixes))
	for j, p := range rule.Prefixes {
		if !p.IsValid() {
			return compiledIPRule{}, fmt.Errorf("IP allowlist rule %d (%q) prefix %d is invalid", index, rule.Name, j)
		}
		prefixes = append(prefixes, p.Masked())
	}
	name := strings.TrimSpace(rule.Name)
	if name == "" {
		name = fmt.Sprintf("ip-rule-%d", index+1)
	}
	domains := make([]string, 0, len(rule.AllowedSenderDomains))
	for _, d := range rule.AllowedSenderDomains {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		normalized, err := dns.NormalizeHostname(trimmed)
		if err != nil {
			return compiledIPRule{}, fmt.Errorf("IP allowlist rule %q has an invalid AllowedSenderDomains entry %q: %w", name, d, err)
		}
		domains = append(domains, normalized)
	}
	return compiledIPRule{
		name:          name,
		prefixes:      prefixes,
		requireTLS:    rule.RequireTLS,
		senderDomains: domains,
	}, nil
}

func (m *ipMatcher) match(peer netip.AddrPort, tlsActive bool) (Identity, *compiledIPRule, bool) {
	if m == nil || !peer.IsValid() {
		return Identity{}, nil, false
	}
	addr := peer.Addr().Unmap()
	for i := range m.rules {
		rule := &m.rules[i]
		if !slices.ContainsFunc(rule.prefixes, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			continue
		}
		if rule.requireTLS && !tlsActive {
			continue
		}
		return Identity{
			Method:      AuthIPAllowlist,
			Principal:   addr.String(),
			PeerAddr:    peer,
			MatchedRule: rule.name,
		}, rule, true
	}
	return Identity{}, nil, false
}

func (r *compiledIPRule) allowsSender(mailFrom string) error {
	if r == nil || len(r.senderDomains) == 0 {
		return nil
	}
	if mailFrom == "" {
		return errors.New("null sender is not permitted by IP allowlist sender-domain restriction")
	}
	at := strings.LastIndexByte(mailFrom, '@')
	if at < 0 || at+1 >= len(mailFrom) {
		return errors.New("sender address has no domain")
	}
	domain := strings.ToLower(mailFrom[at+1:])
	for _, allowed := range r.senderDomains {
		if domain == allowed {
			return nil
		}
	}
	return fmt.Errorf("sender domain %q is not permitted by IP allowlist rule %q", domain, r.name)
}
