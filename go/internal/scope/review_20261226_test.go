package scope

import "testing"

// Adversarial review 2026-12-26: allowlist bypass spellings.
func TestReview20261226TrailingDotExactSpelling(t *testing.T) {
	// Pinned policy: a trailing root dot is a different
	// spelling and fails closed unless the entry itself
	// carries it.
	if _, err := NewScope("lab.internal.").Check("https://lab.internal./x"); err != nil {
		t.Errorf("dotted entry/dotted target refused: %v", err)
	}
	for _, tc := range []struct{ entry, target string }{
		{"localhost", "http://localhost./x"},
		{"lab.internal.", "https://lab.internal/x"},
		{"localhost", "http://localhost../x"},
		{"localhost", "http://.localhost/x"},
		{".", "http://localhost/x"},
	} {
		if _, err := NewScope(tc.entry).Check(tc.target); err == nil {
			t.Errorf("entry %q approved target %q", tc.entry, tc.target)
		}
	}
}

func TestReview20261226NonHostEntriesDropped(t *testing.T) {
	// Entries that can never be a hostname (pattern, URL,
	// port, userinfo, path, whitespace) must not be stored
	// where a later reader might honour them as patterns.
	for _, entry := range []string{
		"*.example.com", "https://example.com", "example.com:8080",
		"user@example.com", "example.com/path", "exam ple.com",
		"example.com?x=1", "example.com#frag", `example\.com`,
		"fe80::1%eth0", "[example.com]", "example..com",
	} {
		s := NewScope(entry)
		if len(s.AllowedHosts) != 0 {
			t.Errorf("entry %q stored as %v", entry, s.AllowedHosts)
		}
		if len(s.Clone().AllowedHosts) != 0 {
			t.Errorf("entry %q survived Clone as %v", entry, s.Clone().AllowedHosts)
		}
	}
	// Positive controls: plain, IPv6 and underscore hosts store.
	for _, entry := range []string{"example.com", "::1", "[::1]", "lab_host.internal"} {
		if len(NewScope(entry).AllowedHosts) != 1 {
			t.Errorf("entry %q not stored", entry)
		}
	}
}

func TestReview20261226BypassSpellingsRefused(t *testing.T) {
	d := DefaultScope()
	for _, target := range []string{
		"http://user:pass@localhost/", "http://@localhost/",
		"http://localhost@evil.example/", "http://evil.example#@localhost/",
		"http://ｌocalhost/", "http://localhost。/", "http://localhost／evil.example/",
		"http://127.1/", "http://0x7f.0.0.1/", "http://2130706433/",
		"http://0177.0.0.1/", "http://[0:0:0:0:0:0:0:1]/",
		"http://[::ffff:127.0.0.1]/", "http://localhost:0/",
		"http://localhost:65536/", "http://localhost:99999999999999999999/",
	} {
		if _, err := d.Check(target); err == nil {
			t.Errorf("target %q approved", target)
		}
	}
	// Positive controls: fragment after an allowed host and
	// a leading-zero port still connect to the checked host.
	for _, target := range []string{
		"http://localhost/#@evil.example/", "http://localhost:080/x",
		"https://LOCALHOST/x", "http://[::1]:3000/x",
	} {
		if _, err := d.Check(target); err != nil {
			t.Errorf("target %q refused: %v", target, err)
		}
	}
}
