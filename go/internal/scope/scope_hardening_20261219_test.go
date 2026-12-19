package scope

import (
	"strings"
	"testing"
)

// Adversarial hardening, 2026-12-19. Focus: allowlist bypass
// spellings (userinfo, percent-encoding, IPv6, trailing dot,
// unicode, ports) and empty/nil scope. The guard is exact-match
// and fail-closed: a spelling that is not byte-for-byte the
// allowlisted host (after case folding) must be refused, never
// normalised into scope, and an operator entry written in a
// non-host spelling must fail closed rather than widen scope.

// A nil or empty scope refuses everything, including targets
// that look like local labs, and never panics. A hand-built map
// gets no constructor normalisation: false values and
// upper-case keys fail closed.
func TestHardening20261219EmptyAndNilScope(t *testing.T) {
	empty := []*Scope{
		nil,
		{},
		{AllowedHosts: nil},
		{AllowedHosts: map[string]bool{}},
		NewScope(),
		NewScope("", " ", "\t\n"),
		{AllowedHosts: map[string]bool{"localhost": false}},
		{AllowedHosts: map[string]bool{"LOCALHOST": true}},
	}
	for _, s := range empty {
		for _, target := range []string{
			"http://localhost/", "http://127.0.0.1:3000/",
			"http://[::1]/", "localhost", "",
		} {
			assertRefused(t, s, target)
		}
	}
	// An empty key alongside a real entry still never matches
	// a hostless target, and the real entry still works.
	mixed := &Scope{AllowedHosts: map[string]bool{"": true, "localhost": true}}
	assertRefused(t, mixed, "http:///path")
	assertAllowed(t, mixed, "http://localhost/")
	assertAllowed(t, NewScope("", " ", "localhost"), "http://localhost/")
}

// Empty or doubled userinfo is still userinfo: the approved
// string is handed downstream unchanged, so any '@' authority
// form is refused, bare or with a scheme.
func TestHardening20261219UserinfoSpellings(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://@localhost/",
		"http://:@localhost/",
		"http://a@@localhost/",
		"http://localhost@@evil.example.test/",
		"@localhost",
		"user:pass@localhost",
		"http://localhost%3a3000@evil.example.test/",
		"http://localhost;@evil.example.test/",
		`http://evil.example.test\@localhost/`,
	} {
		assertRefused(t, s, target)
	}
	// Refusals must not echo credentials, even when the port
	// is also invalid or the URL does not parse at all.
	for _, target := range []string{
		"http://user:SECRET19@localhost:99999/",
		"http://user:SECRET19@:badport/",
	} {
		_, err := s.Check(target)
		if err == nil || strings.Contains(err.Error(), "SECRET19") {
			t.Errorf("Check(%q) error leaks userinfo: %v", target, err)
		}
	}
}

// Percent-encoded hosts are never decoded into scope: single,
// double, invalid and overlong encodings all fail closed, and
// an encoded allowlist entry does not allow the plain host.
func TestHardening20261219PercentEncoding(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhos%74/",
		"http://%6c%6f%63%61%6c%68%6f%73%74/",
		"http://%256cocalhost/",
		"http://%zzlocalhost/",
		"http://%40localhost/",
		"http://127%2e0%2e0%2e1/",
		"http://%31%32%37.0.0.1/",
		"http://localhost%c0%2eevil.example.test/",
		"http://%5b::1%5d/",
	} {
		assertRefused(t, s, target)
	}
	assertRefused(t, NewScope("%6cocalhost"), "http://localhost/")
	assertRefused(t, NewScope("localhost%2e"), "http://localhost/")
}

// A '%' or '*' in the hostname is never a plain concrete host:
// '%' means an IPv6 zone or a double-encoded spelling, '*'
// means a wildcard that wildcard DNS could resolve to an
// unlisted machine. Even an exact-matching entry must not
// approve them.
func TestHardening20261219WildcardAndPercentHostsNeverApproved(t *testing.T) {
	assertRefused(t, NewScope("*.internal"), "http://*.internal/")
	assertRefused(t, NewScope("*.internal"), "http://lab.internal/")
	assertRefused(t, NewScope("%6cocalhost"), "http://%256cocalhost/")
	assertRefused(t, NewScope("fe80::1%eth0"), "http://[fe80::1%25eth0]/")
	assertRefused(t, &Scope{AllowedHosts: map[string]bool{"*": true}}, "http://*/")
}

// IPv6 spellings of loopback other than the allowlisted
// literal fail closed, as do zone-qualified forms. Entry-side:
// bracketed-with-port, double-bracketed and bracketed-name
// entries are dead, not widened; a padded bracketed entry is
// the same host the operator meant.
func TestHardening20261219IPv6Spellings(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://[::1%25lo]/",
		"http://[0::1]/",
		"http://[::0001]/",
		"http://[::ffff:7f00:1]/",
		"http://[::FFFF:127.0.0.1]/",
		"http://[::1]./",
	} {
		assertRefused(t, s, target)
	}
	assertRefused(t, NewScope("[[::1]]"), "http://[::1]/")
	assertRefused(t, NewScope("[::1]:3000"), "http://[::1]:3000/")
	assertRefused(t, NewScope("[localhost]"), "http://localhost/")
	assertAllowed(t, NewScope(" [::1] "), "http://[::1]:3000/")
	assertAllowed(t, NewScope("::1"), "http://[::1]/")
	// Exact-spelling semantics: an expanded entry approves
	// only that spelling, not the compressed form.
	assertAllowed(t, NewScope("[0::1]"), "http://[0::1]/")
	assertRefused(t, NewScope("[0::1]"), "http://[::1]/")
}

// Trailing/leading dots and alternate IPv4 spellings are
// different strings from the allowlisted host and fail
// closed. A dotted entry approves only the dotted spelling.
func TestHardening20261219DotsAndIPv4Spellings(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhost../",
		"http://127.0.0.1./",
		"http://.localhost/",
		"http://127.000.0.1/",
		"http://127.0.0.01/",
		"http://0x7f.1/",
		"http://0177.1/",
		"http://localhost;evil/",
	} {
		assertRefused(t, s, target)
	}
	assertAllowed(t, NewScope("lab.internal."), "https://lab.internal./")
	assertRefused(t, NewScope("lab.internal."), "https://lab.internal/")
	assertRefused(t, NewScope("lab.internal"), "https://lab.internal./")
}

// Unicode lookalikes and IDNA-mapped spellings are not the
// allowlisted ASCII host and fail closed: ideographic dots,
// fullwidth forms, zero-width space, long-s, ligatures, and
// ß/ς foldings must not be normalised into scope.
func TestHardening20261219UnicodeSpellings(t *testing.T) {
	assertRefused(t, DefaultScope(), "http://localhost\u3002/")
	assertRefused(t, DefaultScope(), "http://localhost\u3002evil.example.test/")
	assertRefused(t, DefaultScope(), "http://\u200blocalhost/")
	assertRefused(t, DefaultScope(), "http://localhost\u200b/")
	assertRefused(t, NewScope("lab.internal"), "https://lab\u3002internal/")
	assertRefused(t, NewScope("lab.internal"), "https://lab\uff0einternal/")
	assertRefused(t, NewScope("s.internal"), "https://\u017f.internal/")
	assertRefused(t, NewScope("ff.internal"), "https://\ufb00.internal/")
	assertRefused(t, NewScope("strasse.example"), "https://stra\u00dfe.example/")
	assertRefused(t, NewScope("\u03c3.example"), "https://\u03c2.example/")
	// Zero-width padding on an entry is not trimmed into a
	// live entry; ordinary and NBSP padding is.
	assertRefused(t, NewScope("\u200blocalhost"), "http://localhost/")
	assertAllowed(t, NewScope("\u00a0localhost\u00a0"), "http://localhost/")
}

// Port spellings: an empty port is the default port and stays
// allowed; non-ASCII, encoded, underscored and zero-valued
// ports are refused even on an allowlisted host.
func TestHardening20261219PortSpellings(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhost:/",
		"localhost:",
		"http://[::1]:/",
	} {
		assertAllowed(t, s, target)
	}
	for _, target := range []string{
		"http://localhost:\uff18\uff10/",
		"http://localhost:%38%30/",
		"http://localhost:8_0/",
		"http://localhost:00000/",
		"http://localhost:00065536/",
	} {
		assertRefused(t, s, target)
	}
}

// Operator entries written as URLs, host:port, userinfo, paths
// or wildcards are dead entries: they must not allow the plain
// host, and a wildcard entry must not allow subdomains.
func TestHardening20261219EntrySpellingsFailClosed(t *testing.T) {
	for _, entry := range []string{
		"localhost:3000",
		"http://localhost",
		"user@localhost",
		"localhost/path",
		"localhost?x=1",
		"localhost#x",
		"local host",
		"*.localhost",
	} {
		assertRefused(t, NewScope(entry), "http://localhost:3000/")
	}
	assertRefused(t, NewScope("*.internal"), "https://lab.internal/")
	// Scheme/bare confusion spellings stay refused.
	s := DefaultScope()
	for _, target := range []string{
		"localhost:3000/path://evil.example.test",
		"https:localhost",
		"///localhost",
		`http://localhost\evil.example.test/`,
	} {
		assertRefused(t, s, target)
	}
}
