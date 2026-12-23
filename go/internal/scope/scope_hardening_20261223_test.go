package scope

// Adversarial review, 2026-12-23 (lane L): pin the exact-
// spelling contract for punycode/unicode and default ports.
// Scope is host-only by design (any port on an allowlisted
// host, lab ports vary); spelling variants of one host are
// never normalised into scope.

import "testing"

func TestHardening20261223PunycodeAndUnicodeExactSpelling(t *testing.T) {
	// Punycode entry approves only the punycode spelling;
	// the unicode form a browser would IDNA-map to it is
	// refused, and vice versa.
	assertAllowed(t, NewScope("xn--mnchen-3ya.de"), "https://xn--mnchen-3ya.de/")
	assertRefused(t, NewScope("xn--mnchen-3ya.de"), "https://m\u00fcnchen.de/")
	assertAllowed(t, NewScope("m\u00fcnchen.de"), "https://m\u00fcnchen.de/")
	assertRefused(t, NewScope("m\u00fcnchen.de"), "https://xn--mnchen-3ya.de/")
	// Homograph of an allowlisted ASCII host stays out.
	assertRefused(t, NewScope("lab.internal"), "https://l\u0430b.internal/")
}

func TestHardening20261223DefaultPortsHostOnlyScope(t *testing.T) {
	s := NewScope("lab.internal")
	// Explicit default ports and lab ports alike: scope
	// judges the host, the port is the operator's lab.
	for _, target := range []string{
		"http://lab.internal/", "http://lab.internal:80/",
		"https://lab.internal:443/", "http://lab.internal:3000/",
		"http://lab.internal:080/",
	} {
		assertAllowed(t, s, target)
	}
	// A default port does not rescue a different host, a
	// trailing dot, or userinfo dressing.
	for _, target := range []string{
		"http://lab.internal.evil.example:80/",
		"http://lab.internal.:80/",
		"http://lab.internal:80@evil.example/",
		"http://evil.example#@lab.internal:80/",
	} {
		assertRefused(t, s, target)
	}
}
