package differ

import (
	"strings"
	"testing"
)

// Review3 2026-12-22: provider-issued credential shapes
// under innocuous keys, as object keys, and in text bodies
// were republished verbatim in diff excerpts/paths (the
// profile-diff --json surface). They must mask like every
// other secret class.
func TestReview3ProviderTokensMasked(t *testing.T) {
	// Assembled at run time so no credential-shaped literal
	// sits in the source tree.
	tokens := []string{
		"ghp_" + "1234567890ABCDEFGHIJ1234",
		"gho_" + "1234567890ABCDEFGHIJ1234",
		"github_pat_" + "1234567890ABCDEFGHIJ1234",
		"AKIA" + "1234567890ABCDEF",
		"ASIA" + "1234567890ABCDEF",
		"xoxb-" + "1234567890-abcdefghij",
		"sk-" + "1234567890abcdefghij1234",
		"sk-proj-" + "1234567890abcdefghij1234",
		"glpat-" + "1234567890abcdefghij",
		"sk_live_" + "1234567890abcdef",
	}
	for _, tok := range tokens {
		a := `{"note":"` + tok + `"}`
		res := Diff(a, `{"note":"other"}`)
		for _, d := range res.Differences {
			if strings.Contains(d.A+d.B+d.Path, tok) {
				t.Errorf("token %s... leaked in diff %+v", tok[:6], d)
			}
		}
		// As an object key.
		res = Diff(`{"`+tok+`":1}`, `{}`)
		for _, d := range res.Differences {
			if strings.Contains(d.A+d.B+d.Path, tok) {
				t.Errorf("token key %s... leaked in diff %+v", tok[:6], d)
			}
		}
		// In a text body.
		res = Diff("prefix "+tok+" suffix", "prefix other suffix")
		for _, d := range res.Differences {
			if strings.Contains(d.A+d.B, tok) {
				t.Errorf("text token %s... leaked in diff %+v", tok[:6], d)
			}
		}
		// Rotation of the token alone is not a difference.
		if res := Diff(a, `{"note":"`+tok+`x"}`); !res.Equal {
			// tok+"x" may fall outside the shape; only
			// assert when it still matches the shape.
			if providerTokenRe.MatchString(tok + "x") {
				t.Errorf("rotated token %s... still differs: %+v", tok[:6], res.Differences)
			}
		}
	}
}

// Bidi/format characters in keys and excerpt values must be
// escaped, not printed raw into paths/excerpts.
func TestReview3BidiEscapedInPathAndExcerpt(t *testing.T) {
	res := Diff("{\"a\u202eb\":1,\"note\":\"x\u202ey\"}",
		"{\"a\u202eb\":2,\"note\":\"z\"}")
	joined := ""
	for _, d := range res.Differences {
		joined += d.Path + d.A + d.B
	}
	if strings.ContainsRune(joined, '\u202e') {
		t.Errorf("raw U+202E in diff output %q", joined)
	}
	if !strings.Contains(joined, `\u202e`) {
		t.Errorf("expected escaped \\u202e in %q", joined)
	}
}
