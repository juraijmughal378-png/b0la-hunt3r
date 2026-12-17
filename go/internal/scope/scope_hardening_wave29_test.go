package scope

import (
	"strings"
	"testing"
)

// Wave 29: an empty/whitespace allowlist entry used to
// match a hostless target — NewScope("") approved
// "http:///path". Hostless is never in scope, however
// the Scope was built, and a nil Scope refuses.
func TestWave29EmptyEntryNeverMatchesHostless(t *testing.T) {
	scopes := []*Scope{
		NewScope(""), NewScope("  \t "), NewScope("localhost", ""),
		{AllowedHosts: map[string]bool{"": true}},
		{}, nil,
	}
	for _, s := range scopes {
		for _, target := range []string{"", "http:///path", "http://:3000/", "https://?x=1"} {
			if got, err := s.Check(target); err == nil {
				t.Errorf("Check(%q) = %q, nil; want refusal", target, got)
			}
		}
	}
	assertAllowed(t, NewScope("localhost", ""), "http://localhost/")
}

// A bracketed IPv6 allowlist entry is the same host the
// operator meant; lookalike encodings still fail closed.
func TestWave29BracketedIPv6EntryAndLookalikes(t *testing.T) {
	assertAllowed(t, NewScope("[::1]"), "http://[::1]:3000/")
	assertRefused(t, NewScope("[::1]"), "http://[::2]/")
	s := DefaultScope()
	for _, target := range []string{
		"http://0x7f000001/", "http://2130706433/", "http://127.1/",
		"http://0177.0.0.1/", "http://localhost./",
		"http://%6cocalhost/", "http://[0:0:0:0:0:0:0:1]/",
		"http://[::ffff:127.0.0.1]/", "http://\u043bocalhost/",
		"http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/",
	} {
		assertRefused(t, s, target)
	}
}

func TestWave29ConfusionSpellingsRefused(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		`http://localhost\@evil.example.test/`,
		"http://evil.example.test#@localhost/",
		"http://localhost%09@evil.example.test/",
		"http://localhost:80@evil.example.test/",
		"\x01http://localhost/", "ht\ttp://localhost/",
		"http://localhost\x7f.evil.example.test/",
	} {
		assertRefused(t, s, target)
	}
	// The refusal must not echo embedded credentials.
	_, err := s.Check("http://user:SECRET29@evil.example.test/")
	if err == nil || strings.Contains(err.Error(), "SECRET29") {
		t.Errorf("error leaks userinfo: %v", err)
	}
}

func TestWave29PortBoundaries(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhost:1/", "http://localhost:65535/",
		"http://localhost:00080/", "https://localhost:00443/",
	} {
		assertAllowed(t, s, target)
	}
	for _, target := range []string{
		"http://localhost:0/", "http://localhost:65536/",
		"http://localhost:99999999999999999999/",
		"http://localhost:80.0/", "http://[::1%25eth0]/",
	} {
		assertRefused(t, s, target)
	}
}

func TestWave29DeterministicAndIndependent(t *testing.T) {
	a, b := NewScope("lab.internal"), NewScope("lab.internal")
	a.AllowedHosts["evil.example.test"] = true
	assertRefused(t, b, "https://evil.example.test/")
	for i := 0; i < 50; i++ {
		assertAllowed(t, b, "https://LAB.internal:8443/x")
		assertRefused(t, b, "https://lab.internal.evil.example.test/")
	}
}
