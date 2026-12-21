package scope

// Hardening extra wave4: whitespace/control/format bytes
// anywhere in an approved target (parser differential +
// log spoofing, since Check returns the string unchanged)
// and a nil *OutOfScopeError must not panic.

import "testing"

func TestWave4WhitespaceControlFormatRefused(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhost/ ", // trailing space was approved
		"http://localhost/a b",
		"http://localhost/?q=a b",
		"http://localhost/#a b",
		"http://localhost/\ta",
		"http://localhost/a\u00a0b", // NBSP
		"http://localhost/a\u3000b", // ideographic space
		"http://localhost/a\u200bb", // zero-width space
		"http://localhost/a\u202eb", // bidi override
		"http://localhost/a\ufeffb", // BOM/ZWNBSP
		"localhost:3000/a b",
		" http://localhost/",
	} {
		assertRefused(t, s, target)
	}
	// Percent-encoded forms are the safe spelling and stay
	// allowed; ordinary targets are untouched.
	assertAllowed(t, s, "http://localhost/a%20b?q=a%09b")
	assertAllowed(t, s, "http://localhost:3000/path?x=1#frag")
}

func TestWave4NilOutOfScopeError(t *testing.T) {
	var e *OutOfScopeError
	if e.Error() == "" {
		t.Fatal("nil OutOfScopeError rendered empty")
	}
}
