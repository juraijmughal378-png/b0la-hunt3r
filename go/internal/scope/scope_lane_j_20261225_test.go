package scope

import "testing"

// Lane J 2026-12-25: allowlist bypass spellings probed
// against the default local-lab scope. None reproduced
// a bypass; this pins the refusals (and the legitimate
// spellings that must keep working).
func TestLaneJAllowlistBypassSpellingsRefused(t *testing.T) {
	def := DefaultScope()
	for _, target := range []string{
		// Trailing dot / alternate loopback spellings.
		"http://localhost./", "http://127.1/",
		"http://0x7f000001/", "http://2130706433/",
		"http://0177.0.0.1/", "http://[0:0:0:0:0:0:0:1]/",
		"http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/",
		"http://0.0.0.0/", "http://[::]/",
		// Percent-encoding in the host.
		"http://%6cocalhost/", "http://localhost%2e/",
		"http://localhost%00.evil.com/",
		"http://localhost:%38%30/",
		// Userinfo / @ confusion.
		"http://localhost@evil.com/",
		"http://evil.com#@localhost/",
		"http://localhost:80@evil.com/",
		"http://user:pass@localhost/",
		"localhost@evil.com",
		// Scheme-relative, backslash, wrong scheme.
		"//evil.com/", `http:\\evil.com/`,
		`http://evil.com\@localhost/`, "ftp://localhost/",
		// DNS-rebind-shaped names: a name is in scope
		// only when the operator allowlisted that exact
		// name; lookalike/rebind spellings never match.
		"http://localhost.evil.com/",
		"http://127.0.0.1.nip.io/",
		"http://localhost.evil.com./",
		// Ports.
		"http://localhost:0/", "http://localhost:65536/",
		"http://localhost:+80/",
		// Hostless, zone, homograph/fullwidth/ideographic dot.
		"http:///localhost/", "http://[fe80::1%25eth0]/",
		"http://\u043bocalhost/", "http://\uff4cocalhost/",
		"http://localhost\u3002evil.com/",
		"http://localhost\u3002/",
	} {
		if _, err := def.Check(target); err == nil {
			t.Errorf("Check(%q) approved, want refusal", target)
		}
	}
	for _, target := range []string{
		"http://localhost/", "http://LOCALHOST/",
		"https://localhost:8443/x", "http://127.0.0.1:8080/",
		"http://[::1]/", "localhost", "localhost:8080/x",
		// A leading-zero port is the same port.
		"http://localhost:080/",
	} {
		if _, err := def.Check(target); err != nil {
			t.Errorf("Check(%q) refused: %v", target, err)
		}
	}
	// Entry spellings that must not widen the list:
	// a URL, a host:port, or a wildcard entry matches
	// nothing; case/space/bracket spellings match only
	// the exact host.
	for _, entry := range []string{
		"http://localhost", "localhost:8080", "*.localhost",
	} {
		s := NewScope(entry)
		for _, target := range []string{
			"http://localhost/", "http://sub.localhost/",
		} {
			if _, err := s.Check(target); err == nil {
				t.Errorf("entry %q approved %q", entry, target)
			}
		}
	}
	if _, err := NewScope(" LOCALHOST ").Check(
		"http://localhost/"); err != nil {
		t.Errorf("case/space entry refused exact host: %v", err)
	}
	if _, err := NewScope("[::1]").Check(
		"http://[::1]/"); err != nil {
		t.Errorf("bracketed entry refused exact host: %v", err)
	}
}
