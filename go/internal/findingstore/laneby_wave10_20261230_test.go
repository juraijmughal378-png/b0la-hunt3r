package findingstore

// Lane BY wave10 2026-12-30: IPv4 host spelling drift.
// canonicalAuthority already folds IPv6 spellings
// ([0:0::1] == [::1], v4-mapped == dotted) because
// they are one host, but the WHATWG IPv4 spellings
// every browser/curl resolves to the same address —
// single decimal/hex/octal number, short forms
// (127.1, 127.0.1), per-part hex/octal — templated
// apart, so one hole rediscovered under an alternate
// spelling of its own host counted as a new finding.

import "testing"

func TestLaneBYWave10IPv4HostSpellingsTemplateTogether(t *testing.T) {
	for name, pair := range map[string][2]string{
		"single decimal": {"https://2130706433/api/1", "https://127.0.0.1/api/2"},
		"single hex":     {"https://0x7f000001/api/1", "https://127.0.0.1/api/2"},
		"short two-part": {"https://127.1/api/1", "https://127.0.0.1/api/2"},
		"short three":    {"https://127.0.1/api/1", "https://127.0.0.1/api/2"},
		"octal part":     {"https://0177.0.0.1/api/1", "https://127.0.0.1/api/2"},
		"hex part":       {"https://0x7f.0.0.1/api/1", "https://127.0.0.1/api/2"},
		"trailing dot":   {"https://2130706433./api/1", "https://127.0.0.1/api/2"},
		"nondefault port": {"https://2130706433:8443/api/1",
			"https://127.0.0.1:8443/api/2"},
		"default port": {"https://0x7f000001:443/api/1", "https://127.0.0.1/api/2"},
		"scheme-less":  {"//127.1/api/1", "//127.0.0.1/api/2"},
		"wide last part": {"https://192.168.257/api/1",
			"https://192.168.1.1/api/2"},
	} {
		if got, want := TemplateURL(pair[0]), TemplateURL(pair[1]); got != want {
			t.Errorf("%s: TemplateURL(%q) = %q, want %q (same host as %q)",
				name, pair[0], got, want, pair[1])
		}
	}
	// The same hole under an alternate host spelling
	// deduplicates, it does not spawn a twin.
	store := New()
	base := Finding{Class: "bola", OwnerLabel: "alice", AccessedAs: "bob",
		Method: "GET", URL: "https://127.0.0.1/api/notes/1"}
	alt := base
	alt.URL = "https://2130706433/api/notes/2"
	if !store.Add(base) {
		t.Fatalf("first finding not new")
	}
	if store.Add(alt) {
		t.Errorf("alternate IPv4 spelling counted as a new finding")
	}
	// Positive controls: a different address, an
	// invalid IPv4 spelling and a numeric-looking
	// hostname stay distinct / verbatim.
	for name, pair := range map[string][2]string{
		"different address": {"https://2130706434/api/1", "https://127.0.0.1/api/2"},
		"different port":    {"https://127.1:8443/api/1", "https://127.0.0.1/api/2"},
		"invalid part":      {"https://256.0.0.1/api/1", "https://0.0.0.1/api/2"},
		"five parts":        {"https://1.2.3.4.5/api/1", "https://1.2.3.4/api/2"},
		"numeric hostname":  {"https://123.example.com/api/1", "https://123.0.0.1/api/2"},
	} {
		if TemplateURL(pair[0]) == TemplateURL(pair[1]) {
			t.Errorf("%s: %q and %q must not template together (%q)",
				name, pair[0], pair[1], TemplateURL(pair[0]))
		}
	}
	if got := TemplateURL("https://256.0.0.1/api/1"); got != "https://256.0.0.1/api/{id}" {
		t.Errorf("invalid IPv4 spelling rewritten: %q", got)
	}
}
