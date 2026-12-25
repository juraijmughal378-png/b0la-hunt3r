package loginform

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 lane AA (2026-12-25): WHATWG authority spellings
// a browser resolves to a foreign host must not read as
// a same-host path. Before the fix, "https:////evil…"
// and "https:evil…" on an http page produced only the
// quiet password-form inventory row.
func TestLaneAA20261225AuthoritySpellings(t *testing.T) {
	cases := []struct {
		page, action string
		wantCross    bool
	}{
		{"http://victim.example/login", "////evil.example/login", true},
		{"http://victim.example/login", "///evil.example/login", true},
		{"https://victim.example/login", `\\\/\evil.example/login`, true},
		{"http://victim.example/login", "https:////evil.example/login", true},
		{"http://victim.example/login", "https:evil.example/login", true},
		{"http://victim.example/login", "https:/evil.example/login", true},
		{"https://victim.example/login", "http:evil.example/login", true},
		// Same-scheme bare colon is a same-host path in a
		// browser: no cross-origin verdict.
		{"https://victim.example/login", "https:evil.example/login", false},
		{"https://victim.example/login", "https:/login", false},
		{"https://victim.example/login", "/login", false},
	}
	for _, tc := range cases {
		ex := models.Exchange{
			Method: "GET", URL: tc.page, Status: 200,
			IdentityLabel: "alice",
			ResponseBody: `<form method="post" action="` + tc.action +
				`"><input type="password" autocomplete="off"></form>`,
		}
		cross := false
		for _, e := range Analyze([]models.Exchange{ex}) {
			if e.Verdict == VerdictCrossOriginAction {
				cross = true
				found := false
				for _, h := range e.Hosts {
					if h == "evil.example" {
						found = true
					}
				}
				if !found {
					t.Errorf("%s action %q: cross-origin hosts %v, want evil.example",
						tc.page, tc.action, e.Hosts)
				}
			}
		}
		if cross != tc.wantCross {
			t.Errorf("%s action %q: cross-origin=%v, want %v",
				tc.page, tc.action, cross, tc.wantCross)
		}
	}
}
