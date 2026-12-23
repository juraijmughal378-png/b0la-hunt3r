package scope

import "testing"

// Extra wave 2B (allowlist bypass review): parser-differential
// spellings must never be approved. Browsers treat a
// backslash as a slash in special-scheme URLs, so an approved
// string carrying one can connect (or render as a link) to a
// different host than the one checked; alternate IP spellings
// and lookalike/trailing-dot hostnames are not the allowlisted
// host and stay refused (fail closed, never normalised in).
func TestWave2BParserDifferentialSpellingsRefused(t *testing.T) {
	s := DefaultScope()
	for _, target := range []string{
		`http://localhost\@evil.example/`,
		`http://evil.example\@localhost/`,
		`http:\\evil.example\`,
		`http:/\evil.example/`,
		`http://localhost\evil.example/`,
		"http://localhost%09@evil.example/",
		"http://0x7f000001/",
		"http://2130706433/",
		"http://127.1/",
		"http://0177.0.0.1/",
		"http://[0:0:0:0:0:0:0:1]/",
		"http://[::ffff:127.0.0.1]/",
		"http://localhost./",
		"http://lοcalhost/", // Greek omicron lookalike
		"http://localhost%2e/",
	} {
		if got, err := s.Check(target); err == nil {
			t.Errorf("Check(%q) approved as %q, want refusal", target, got)
		}
	}
	// The plain allowlisted spellings still pass unchanged.
	for _, target := range []string{
		"http://localhost:8888/x",
		"https://127.0.0.1/x",
		"http://[::1]:3000/x",
	} {
		if got, err := s.Check(target); err != nil || got != target {
			t.Errorf("Check(%q) = %q, %v; want unchanged approval", target, got, err)
		}
	}
}
