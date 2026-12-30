package jwtalg

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane T wave3 2026-12-30: disguised header KEYS
// (fullwidth/cyrillic "ａlg", "ｊku") made the token
// invisible or hid a duplicate alg=none behind a plain
// HS256, although disguised alg VALUES and jwtclaims'
// alg key already fold. Keys fold the same way now.
func TestReview20261230DisguisedHeaderKeys(t *testing.T) {
	cases := []struct {
		header  string
		verdict string
	}{
		{`{"ａlg":"none"}`, VerdictAlgNoneServed},
		{"{\"аlg\":\"none\"}", VerdictAlgNoneServed},
		{`{"alg":"HS256","ａlg":"none"}`, VerdictAlgNoneServed},
		{`{"alg":"HS256","ｊku":"https://evil.example/keys"}`, VerdictKeyURLServed},
		{`{"alg":"HS256","ｋid":"../../etc/passwd"}`, VerdictKidInjectionShapedServed},
		// Positive controls: plain spellings unchanged.
		{`{"alg":"none"}`, VerdictAlgNoneServed},
		{`{"alg":"HS256","kid":"key-1"}`, VerdictJWTServed},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/me?t=" + token(tc.header, "sig"),
		}})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict {
			t.Errorf("header %s: entries %+v, want one %s", tc.header, entries, tc.verdict)
		}
	}
}
