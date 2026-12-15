package scope

import (
	"errors"
	"testing"
)

// Hardening tests for the scope guard. These encode the secure
// behaviour the guard is expected to have: only http/https targets
// on an allowlisted host, with no userinfo, a sane port, and
// case-insensitive host matching on both sides of the comparison.
// A failure here is a real finding against scope.go, not a test bug:
// the guard is the first and last word on what may be tested, and
// Check returns the target string unchanged for downstream use.

func assertAllowed(t *testing.T, s *Scope, target string) {
	t.Helper()
	got, err := s.Check(target)
	if err != nil {
		t.Errorf("Check(%q) refused: %v; want allowed", target, err)
		return
	}
	if got != target {
		t.Errorf("Check(%q) = %q; want target returned unchanged", target, got)
	}
}

func assertRefused(t *testing.T, s *Scope, target string) {
	t.Helper()
	got, err := s.Check(target)
	if err == nil {
		t.Errorf("Check(%q) = %q, nil error; want refusal", target, got)
		return
	}
	var oos *OutOfScopeError
	if !errors.As(err, &oos) {
		t.Errorf("Check(%q) error = %T (%v); want *OutOfScopeError", target, err, err)
	}
	if got != "" {
		t.Errorf("Check(%q) returned %q alongside error; want empty string", target, got)
	}
}

func TestHardeningDefaultAllowsLocalLabs(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhost",
		"https://localhost",
		"http://localhost:3000",
		"https://localhost:8443/api/v1/users/1",
		"http://127.0.0.1",
		"http://127.0.0.1:8888/",
		"https://127.0.0.1:443/x?y=1",
		"http://[::1]",
		"http://[::1]:3000/",
		"https://[::1]:8443/",
		// Bare host / host:port forms (no scheme) are an existing,
		// supported input shape and must keep working.
		"localhost",
		"localhost:3000",
		"127.0.0.1:8888",
		"[::1]:3000",
		// Scheme and host case must not matter.
		"HTTP://localhost/",
		"HtTpS://LOCALHOST/",
		"http://LocalHost:3000/",
	} {
		t.Run(target, func(t *testing.T) { assertAllowed(t, s, target) })
	}
}

func TestHardeningDefaultRefusesPublicAndLookalikes(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		// Public / non-lab hosts.
		"https://example.com",
		"http://example.com:80/",
		"https://8.8.8.8/",
		"http://192.168.1.1/",
		"http://10.0.0.5:8080/",
		"http://172.16.0.1/",
		// Cloud metadata endpoint must never be in default scope.
		"http://169.254.169.254/latest/meta-data/",
		"http://[fd00:ec2::254]/",
		// Lookalikes and suffix/prefix tricks.
		"http://localhost.evil.example.test/",
		"http://evil.localhost/",
		"http://notlocalhost/",
		"http://localhostx/",
		"http://127.0.0.1.evil.example.test/",
		"http://localhost./",     // trailing-dot form: fail closed
		"http://loc\u0430lhost/", // Cyrillic 'а' lookalike
		// Alternate loopback encodings are not the allowlisted
		// literals and must fail closed, not be normalised in.
		"http://0.0.0.0/",
		"http://127.0.0.2/",
		"http://127.1/",
		"http://2130706433/",         // 127.0.0.1 as a single integer
		"http://0x7f000001/",         // 127.0.0.1 in hex
		"http://0177.0.0.1/",         // 127.0.0.1 in octal
		"http://[::ffff:127.0.0.1]/", // IPv4-mapped loopback
		"http://[0:0:0:0:0:0:0:1]/",  // expanded ::1
		"http://%6cocalhost/",        // percent-encoded host
		"http://localhost%2e/",       // percent-encoded dot
		"http://localhost%00.evil.example.test/",
	} {
		t.Run(target, func(t *testing.T) { assertRefused(t, s, target) })
	}
}

func TestHardeningRefusesUserinfo(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		// Classic confusion: the allowlisted name is only the
		// userinfo; the real host is external. (Already refused.)
		"http://localhost@evil.example.test/",
		"http://127.0.0.1@evil.example.test/",
		"http://%6cocalhost@evil.example.test/",
		"http://localhost%09@evil.example.test/",
		"localhost@evil.example.test",
		// Userinfo with an allowlisted real host must also be
		// refused: Check returns the string unchanged, so embedded
		// credentials would flow into requests, logs and evidence
		// packs, and "evil.example.test@localhost" reads as the
		// opposite of where it connects.
		"http://evil.example.test@localhost/",
		"http://user@localhost/",
		"http://user:pass@localhost:3000/",
		"http://user:pass@127.0.0.1:8888/",
		"http://user:pass@[::1]/",
		"http://a@b@localhost/",
		"http://:pass@localhost/",
	} {
		t.Run(target, func(t *testing.T) { assertRefused(t, s, target) })
	}
}

func TestHardeningRefusesNonHTTPSchemes(t *testing.T) {
	s := DefaultScope()
	// An allowlisted host must not make a non-HTTP scheme testable:
	// the approved target string is handed downstream unchanged, so
	// file://, gopher:// etc. must be stopped at the guard.
	for _, target := range []string{
		"ftp://localhost/x",
		"file://localhost/etc/passwd",
		"file://127.0.0.1/etc/passwd",
		"gopher://127.0.0.1/x",
		"dict://localhost/",
		"ldap://localhost/",
		"ws://localhost/socket",
		"wss://localhost/socket",
		"javascript://localhost/%0aalert(1)",
		// Non-HTTP scheme to an external host: refused either way.
		"ftp://evil.example.test/",
		"file://evil.example.test/etc/passwd",
	} {
		t.Run(target, func(t *testing.T) { assertRefused(t, s, target) })
	}
}

func TestHardeningAllowlistCaseInsensitive(t *testing.T) {
	// Target-side case: host in the URL may be any case.
	assertAllowed(t, DefaultScope(), "http://LOCALHOST:3000/")
	assertAllowed(t, NewScope("lab.internal"), "https://LAB.INTERNAL/")
	assertAllowed(t, NewScope("lab.internal"), "https://Lab.Internal:8443/")

	// Allowlist-side case: an operator who writes the entry in
	// mixed/upper case must get the same matching, not a silently
	// dead entry.
	t.Run("mixed-case allowlist entry", func(t *testing.T) {
		assertAllowed(t, NewScope("LaB.InTeRnAl"), "https://lab.internal/")
		assertAllowed(t, NewScope("LaB.InTeRnAl"), "https://LAB.INTERNAL/")
	})
	t.Run("upper-case allowlist entry", func(t *testing.T) {
		assertAllowed(t, NewScope("LOCALHOST"), "http://localhost/")
	})

	// Case-insensitivity must not widen scope to other hosts.
	assertRefused(t, NewScope("LaB.InTeRnAl"), "https://lab.internal.evil.example.test/")
	assertRefused(t, NewScope("LaB.InTeRnAl"), "https://other.internal/")
}

func TestHardeningPortHandling(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		"http://localhost:1/",
		"http://localhost:80/",
		"http://localhost:3000/",
		"http://localhost:65535/",
		"http://127.0.0.1:8888/",
		"http://[::1]:3000/",
		"localhost:3000",
	} {
		t.Run("allow "+target, func(t *testing.T) { assertAllowed(t, s, target) })
	}
	for _, target := range []string{
		// Out-of-range / unusable ports on an allowlisted host:
		// the guard approves the string for downstream use, so it
		// must not bless a port no TCP connection can use.
		"http://localhost:0/",
		"http://localhost:65536/",
		"http://localhost:99999/",
		"http://127.0.0.1:99999/",
		// Malformed ports.
		"http://localhost:abc/",
		"http://localhost:-1/",
		"http://localhost:+3000/",
		"http://localhost:3000%09/",
		"http://localhost:3000:4000/",
		// IPv6 literal without brackets is not a valid authority.
		"http://::1/",
		"http://[::1",
		// A port must not smuggle a different host past the guard.
		"http://evil.example.test:80/",
		"http://evil.example.test:3000/",
	} {
		t.Run("refuse "+target, func(t *testing.T) { assertRefused(t, s, target) })
	}
}

func TestHardeningAtConfusion(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		// '@' in fragment/query does not change the host.
		"http://evil.example.test#@localhost/",
		"http://evil.example.test/?next=http://localhost/",
		"http://evil.example.test/@localhost",
		// Encoded '@' in the authority is not a host separator.
		"http://localhost%40evil.example.test/",
		"http://evil.example.test%40localhost/",
		// A "://" later in the string must not turn a bare external
		// host into an apparently-local URL.
		"evil.example.test/?u=http://localhost/",
		"evil.example.test#http://localhost/",
	} {
		t.Run("refuse "+target, func(t *testing.T) { assertRefused(t, s, target) })
	}
	// '@' confined to the path/fragment of a genuinely local
	// target is harmless and stays allowed.
	assertAllowed(t, s, "http://localhost/users/@me")
	assertAllowed(t, s, "http://localhost/#@evil.example.test/")
}

func TestHardeningEmptyHost(t *testing.T) {
	s := DefaultScope()
	for _, tc := range []struct{ name, target string }{
		{"empty string", ""},
		{"scheme only http", "http://"},
		{"scheme only https", "https://"},
		{"empty host with path", "http:///path"},
		{"empty host with port", "http://:3000/"},
		{"empty host with query", "http://?x=1"},
		{"empty host with fragment", "http://#x"},
		{"scheme-relative local", "//localhost/"},
		{"scheme-relative external", "//evil.example.test/"},
		{"missing slashes", "http:localhost"},
		{"single slash", "http:/localhost"},
		{"triple slash", "http:///localhost"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, s, tc.target) })
	}
}

func TestHardeningMalformedTargets(t *testing.T) {
	s := DefaultScope()
	for _, tc := range []struct{ name, target string }{
		{"leading space", " http://localhost/"},
		{"trailing space", "http://localhost /"},
		{"space in host", "http://local host/"},
		{"tab in host", "http://local\thost/"},
		{"newline in host", "http://local\nhost/"},
		{"control char in host", "http://local\x7fhost/"},
		{"backslash authority", `http://localhost\@evil.example.test/`},
		{"backslash scheme", `http:\\evil.example.test\`},
		{"underscore host", "http://local_host/"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertRefused(t, s, tc.target) })
	}
}

func TestHardeningScopeInstancesIndependent(t *testing.T) {
	// Mutating one scope must not widen another scope built later:
	// the default allowlist is a security boundary, not shared state.
	a := DefaultScope()
	a.AllowedHosts["evil.example.test"] = true
	assertRefused(t, DefaultScope(), "https://evil.example.test/")

	// A custom scope contains exactly what was given: no defaults,
	// and an empty custom scope allows nothing.
	assertRefused(t, NewScope(), "http://localhost/")
	assertRefused(t, NewScope("lab.internal"), "http://127.0.0.1/")
	assertAllowed(t, NewScope("lab.internal"), "http://lab.internal:9000/")
}
