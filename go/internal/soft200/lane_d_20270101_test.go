package soft200

import (
	"encoding/base32"
	"strings"
	"testing"
)

// Lane D 2027-01-01: a UTF-16 rendering of the cross
// body interleaves NUL bytes through the canary marker,
// so the plain substring/token search missed a marker
// that was plainly disclosed (fptriage already strips
// NULs for exactly this rendering). The length/entropy
// gate still applies to the marker itself.
func TestLaneDUTF16CanaryMarker(t *testing.T) {
	canary := "canary-7f3a-marker"
	utf16 := func(s string, bigEndian bool) string {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			if bigEndian {
				b.WriteByte(0)
				b.WriteByte(s[i])
			} else {
				b.WriteByte(s[i])
				b.WriteByte(0)
			}
		}
		return b.String()
	}
	owner := Response{Status: 200,
		Body: `{"note":"` + canary + `","owner":"alice"}`}
	for _, be := range []bool{false, true} {
		cross := Response{Status: 200, Body: utf16(
			`{"note":"`+canary+`","owner":"alice"}`, be)}
		got := JudgeEnforcement(Input{
			Owner: owner, Cross: cross, Canary: canary})
		if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
			t.Errorf("bigEndian=%v: %+v, want bypassed canary proof", be, got)
		}
	}
	// Positive controls: a UTF-16 body without the marker
	// is not a bypass, and a weak canary in UTF-16 is
	// still only weak.
	cross := Response{Status: 200, Body: utf16(`{"note":"nothing"}`, false)}
	if got := JudgeEnforcement(Input{
		Owner: owner, Cross: cross, Canary: canary,
	}); got.Verdict == Bypassed {
		t.Fatalf("markerless UTF-16 body judged bypassed: %+v", got)
	}
	weak := Response{Status: 200, Body: utf16(`{"note":"abc123"}`, false)}
	if got := JudgeEnforcement(Input{
		Owner: owner, Cross: weak, Canary: "abc123",
	}); got.Verdict == Bypassed {
		t.Fatalf("weak UTF-16 canary judged proof: %+v", got)
	}
}

// A base32 rendering of the marker is the same leaked
// text as the base64/hex renderings already searched.
func TestLaneDBase32CanaryMarker(t *testing.T) {
	canary := "canary-7f3a-marker"
	owner := Response{Status: 200,
		Body: `{"note":"` + canary + `","owner":"alice"}`}
	for _, form := range []string{
		base32.StdEncoding.EncodeToString([]byte(canary)),
		base32.StdEncoding.WithPadding(base32.NoPadding).
			EncodeToString([]byte(canary)),
		strings.ToLower(base32.StdEncoding.EncodeToString([]byte(canary))),
		base32.HexEncoding.EncodeToString([]byte(canary)),
	} {
		cross := Response{Status: 200, Body: `{"note":"` + form + `"}`}
		got := JudgeEnforcement(Input{
			Owner: owner, Cross: cross, Canary: canary})
		if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
			t.Errorf("base32 form %q: %+v, want bypassed canary proof", form, got)
		}
	}
}
