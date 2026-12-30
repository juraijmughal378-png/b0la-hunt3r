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
	"unicode"
	"unicode/utf8"
)

// DefaultAllowedHosts is the default allowlist: local lab targets.
var DefaultAllowedHosts = []string{"localhost", "127.0.0.1", "::1"}

// OutOfScopeError is returned when a target is not on the allowlist
// (Python: OutOfScopeError).
type OutOfScopeError struct {
	Host string
}

func (e *OutOfScopeError) Error() string {
	if e == nil {
		return "target is not in scope"
	}
	return fmt.Sprintf(
		"Target host '%s' is not in scope. "+
			"B0LA-HUNT3R only tests allowlisted targets (default: local labs). "+
			"Add the host to the scope allowlist only if you own the target "+
			"or hold written authorisation to test it.",
		e.Host,
	)
}

// Scope enforces the target allowlist. It is
// HOST-only (review 2026-12-27): any port on an
// allowlisted host passes, and a host:port entry is
// dropped rather than narrowing — operators must not
// treat scope as port confinement for a lab host that
// also runs admin services.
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
	// An entry that can never be a hostname — pattern,
	// URL, port, userinfo, path, whitespace/control,
	// empty label — is dropped, never stored where a
	// later reader might honour it as a pattern
	// (review 2026-12-26). One trailing root dot is a
	// deliberate exact spelling and stays.
	if h == "" || strings.HasPrefix(h, ".") ||
		strings.Contains(h, "..") ||
		strings.ContainsAny(h, "*%/@?#\\[]") {
		return ""
	}
	for _, r := range h {
		if r <= 0x20 || r == 0x7f {
			return ""
		}
	}
	// One colon is host:port, not a host; several colons
	// are an IPv6 literal, which Hostname() returns bare.
	if strings.Count(h, ":") == 1 {
		return ""
	}
	return h
}

// denyKey folds a normalised host for deny comparison
// only: one trailing root dot names the same DNS host,
// so a deny spelled "localhost." must veto the plain
// allow and vice versa (wave3 2026-12-30). Allow
// matching stays exact-spelling (pinned 2026-12-26).
func denyKey(h string) string {
	return strings.TrimSuffix(h, ".")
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

// Clone returns an independent copy of the allowlist:
// engines snapshot their Scope at construction so later
// mutation of the caller's map can neither widen a live
// engine nor race its checks (wave 14A, the crawl
// precedent). A nil Scope clones to nil, which Check
// refuses; a nil map clones to a usable empty allowlist.
func (s *Scope) Clone() *Scope {
	if s == nil {
		return nil
	}
	hosts := make(map[string]bool, len(s.AllowedHosts))
	// Review 2026-12-28: an explicit deny must win over
	// an allow in a variant spelling ("localhost": false
	// beside "LOCALHOST": true) — skipping false entries
	// resurrected the denied host in the snapshot, so
	// Clone widened scope. Collect normalised denies
	// first; they veto any allow of the same host.
	denied := make(map[string]bool)
	for host, allowed := range s.AllowedHosts {
		if !allowed {
			if host = normalizeEntry(host); host != "" {
				denied[denyKey(host)] = true
			}
		}
	}
	for host, allowed := range s.AllowedHosts {
		// Normalise hand-built entries exactly as the
		// constructors do, and drop entries that can
		// never name a concrete host (empty, wildcard,
		// percent/zone spellings): a snapshot must not
		// carry a spelling Check would refuse as a
		// target but a later reader might honour as a
		// pattern (lane B).
		if !allowed {
			continue
		}
		if host = normalizeEntry(host); host != "" && !denied[denyKey(host)] {
			hosts[host] = true
		}
	}
	return &Scope{AllowedHosts: hosts}
}

// Check returns the target unchanged when its host is allowlisted,
// or an *OutOfScopeError otherwise.
// hasUnsafeRune reports whitespace, control or invisible
// format/bidi characters anywhere in the target. The
// approved string is handed downstream unchanged: browsers
// strip tab/newline and trim spaces (parser differential),
// and bidi/format bytes spoof logs and evidence. A target
// needing them must percent-encode them (wave4). Wave31
// second pass: the enumerated list missed the rest of
// Unicode category Cf (tag characters U+E0020-E007F,
// U+0600, U+070F, interlinear annotation, ...), C1
// controls (U+0080-U+009F, incl. CSI U+009B), variation
// selectors supplement, U+034F/U+17B4/U+17B5, and invalid
// UTF-8 bytes (range yields U+FFFD, which matched no
// listed rune) — all were approved verbatim.
func hasUnsafeRune(target string) bool {
	if !utf8.ValidString(target) {
		return true
	}
	// A backslash is a slash to browsers in special-scheme
	// URLs but an ordinary byte to Go's parser: an approved
	// string carrying one can connect/render to a different
	// host than the one checked (wave 2B parser-differential
	// review). Percent-encode it if it is really path data.
	if strings.ContainsRune(target, '\\') {
		return true
	}
	for _, r := range target {
		switch {
		case r < 0x20 || r >= 0x7f && r <= 0x9f || unicode.IsSpace(r):
			return true
		case unicode.Is(unicode.Cf, r):
			return true
		case r == 0x034f || r == 0x17b4 || r == 0x17b5:
			return true
		case r == 0x115f || r == 0x1160 || r == 0x3164 ||
			r == 0xffa0 || r == 0xfffc || r == 0x2065:
			// Hangul fillers and the object-replacement
			// character render as nothing/placeholder in
			// logs and evidence; U+2065 is unassigned in
			// the format block (wave 5B).
			return true
		case r >= 0xfe00 && r <= 0xfe0f:
			return true
		case r >= 0xe0100 && r <= 0xe01ef:
			return true
		}
	}
	return false
}

func (s *Scope) Check(target string) (string, error) {
	if hasUnsafeRune(target) {
		return "", &OutOfScopeError{Host: ""}
	}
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
	// A '%' or '*' hostname is never a plain concrete
	// host: '%' means an IPv6 zone or a double-encoded
	// spelling, '*' a wildcard that wildcard DNS could
	// resolve to an unlisted machine. Refuse even if an
	// entry exact-matches it (hardening 2026-12-19).
	// A hostless target is never in scope, even if a
	// caller hand-built AllowedHosts with an empty key,
	// and a nil Scope refuses rather than panicking.
	if host == "" || strings.ContainsAny(host, "*%") ||
		s == nil || !s.AllowedHosts[host] {
		return "", &OutOfScopeError{Host: host}
	}
	// Review 2026-12-28 second pass: Clone made an
	// explicit deny win over a variant-spelling allow,
	// but Check on a hand-built Scope never consulted
	// the deny — {"localhost": true, "LOCALHOST":
	// false} approved. A normalised deny vetoes here
	// too, snapshot or not.
	for entry, allowed := range s.AllowedHosts {
		if !allowed {
			if e := normalizeEntry(entry); e != "" &&
				denyKey(e) == denyKey(host) {
				return "", &OutOfScopeError{Host: host}
			}
		}
	}
	return target, nil
}
