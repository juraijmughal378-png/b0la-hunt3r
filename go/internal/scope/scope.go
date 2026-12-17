// Package scope is the scope guard: the first and last word on what
// may be tested.
//
// A target is testable only if it is on the allowlist. The default
// allowlist is local lab targets (OWASP crAPI / Juice Shop on
// localhost). Anything else must be added explicitly by the operator,
// who is responsible for authorisation. The guard runs before any
// network traffic is generated.
//
// Mirrors b0la_hunt3r/scope.py.
package scope

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// DefaultAllowedHosts is the default allowlist: local lab targets.
var DefaultAllowedHosts = []string{"localhost", "127.0.0.1", "::1"}

// OutOfScopeError is returned when a target is not on the allowlist
// (Python: OutOfScopeError).
type OutOfScopeError struct {
	Host string
}

func (e *OutOfScopeError) Error() string {
	return fmt.Sprintf(
		"Target host '%s' is not in scope. "+
			"B0LA-HUNT3R only tests allowlisted targets (default: local labs). "+
			"Add the host to the scope allowlist only if you own the target "+
			"or hold written authorisation to test it.",
		e.Host,
	)
}

// Scope enforces the target allowlist.
type Scope struct {
	AllowedHosts map[string]bool
}

// normalizeEntry folds one allowlist entry to the form
// Check compares against: trimmed, lower-cased, and a
// bracketed IPv6 literal ("[::1]") unbracketed, since
// Hostname() never returns brackets. An empty entry
// normalises to "" and is dropped by the constructors:
// an empty allowlist entry must never match a hostless
// target (wave 29 — NewScope("") approved "http:///x").
func normalizeEntry(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") &&
		strings.Contains(h, ":") {
		h = h[1 : len(h)-1]
	}
	return h
}

// DefaultScope returns a Scope with the default local-lab allowlist.
func DefaultScope() *Scope {
	s := &Scope{AllowedHosts: make(map[string]bool, len(DefaultAllowedHosts))}
	for _, h := range DefaultAllowedHosts {
		if h = normalizeEntry(h); h != "" {
			s.AllowedHosts[h] = true
		}
	}
	return s
}

// NewScope returns a Scope allowing exactly the given hosts.
func NewScope(hosts ...string) *Scope {
	s := &Scope{AllowedHosts: make(map[string]bool, len(hosts))}
	for _, h := range hosts {
		if h = normalizeEntry(h); h != "" {
			s.AllowedHosts[h] = true
		}
	}
	return s
}

// Check returns the target unchanged when its host is allowlisted,
// or an *OutOfScopeError otherwise.
func (s *Scope) Check(target string) (string, error) {
	raw := target
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", &OutOfScopeError{Host: ""}
	}
	// Only http/https targets are testable: an approved
	// ftp/file/gopher/javascript URL handed downstream
	// is a scope escape (hardening tests 2026-12-15).
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return "", &OutOfScopeError{Host: strings.ToLower(parsed.Hostname())}
	}
	// Embedded credentials must never flow into
	// requests, logs or evidence, and userinfo makes a
	// URL read as the opposite of where it connects.
	if parsed.User != nil {
		return "", &OutOfScopeError{Host: strings.ToLower(parsed.Hostname())}
	}
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", &OutOfScopeError{Host: strings.ToLower(parsed.Hostname())}
		}
	}
	host := strings.ToLower(parsed.Hostname())
	// A hostless target is never in scope, even if a
	// caller hand-built AllowedHosts with an empty key,
	// and a nil Scope refuses rather than panicking.
	if host == "" || s == nil || !s.AllowedHosts[host] {
		return "", &OutOfScopeError{Host: host}
	}
	return target, nil
}
