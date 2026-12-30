package proofcontract

// Lane BY wave10 2026-12-30: scope matching did not
// canonicalise IP host spellings at all. A pack whose
// scope names 127.0.0.1 but whose exchanges spell the
// same host 2130706433 / 0x7f000001 / 127.1 (the
// WHATWG IPv4 forms browsers resolve identically), or
// whose scope names [::1] while exchanges spell it
// [0:0:0:0:0:0:0:1], was rejected as out of scope —
// the mirror of findingstore, which already folds
// IPv6 drift. Same host, either spelling, either side.

import "testing"

func TestLaneBYWave10ScopeIPHostSpellings(t *testing.T) {
	for name, tc := range map[string][2]string{
		// scope, exchange URL host spelling
		"decimal url":     {"127.0.0.1", "https://2130706433/api/notes/1"},
		"hex url":         {"127.0.0.1", "https://0x7f000001/api/notes/1"},
		"short url":       {"127.0.0.1", "https://127.1/api/notes/1"},
		"octal url":       {"127.0.0.1", "https://0177.0.0.1/api/notes/1"},
		"decimal scope":   {"2130706433", "https://127.0.0.1/api/notes/1"},
		"short scope":     {"127.1", "https://127.0.0.1/api/notes/1"},
		"ipv6 expanded":   {"[::1]", "https://[0:0:0:0:0:0:0:1]/api/notes/1"},
		"ipv6 scope long": {"[0:0:0:0:0:0:0:1]", "https://[::1]/api/notes/1"},
		"v4-mapped scope": {"[::ffff:127.0.0.1]", "https://127.0.0.1/api/notes/1"},
		"v4-mapped url":   {"127.0.0.1", "https://[::ffff:127.0.0.1]/api/notes/1"},
		"port scope":      {"2130706433:8443", "https://127.0.0.1:8443/api/notes/1"},
		"ipv6 port scope": {"[::1]:8443", "https://[0:0::1]:8443/api/notes/1"},
	} {
		pack := laneMPack()
		pack.Safety.ScopeHosts = []string{tc[0]}
		for i := range pack.Exchanges {
			pack.Exchanges[i].URL = tc[1]
		}
		if res := Validate(pack); !res.Valid {
			t.Errorf("%s: scope %q vs %q rejected: %v", name, tc[0], tc[1], res.Problems)
		}
	}
	// Positive controls: a genuinely different
	// address, and a hostname that merely starts with
	// the in-scope address, stay out of scope.
	for name, tc := range map[string][2]string{
		"different address": {"127.0.0.1", "https://2130706434/api/notes/1"},
		"different ipv6":    {"[::1]", "https://[::2]/api/notes/1"},
		"host suffix":       {"127.0.0.1", "https://127.0.0.1.example.com/api/notes/1"},
		"wrong port":        {"127.0.0.1:8443", "https://2130706433:9443/api/notes/1"},
	} {
		pack := laneMPack()
		pack.Safety.ScopeHosts = []string{tc[0]}
		for i := range pack.Exchanges {
			pack.Exchanges[i].URL = tc[1]
		}
		if res := Validate(pack); res.Valid {
			t.Errorf("%s: scope %q vs %q validated, want out of scope", name, tc[0], tc[1])
		}
	}
	if res := Validate(laneMPack()); !res.Valid {
		t.Errorf("baseline pack rejected: %v", res.Problems)
	}
}
