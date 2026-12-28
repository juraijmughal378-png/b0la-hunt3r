package secondpath

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 third pass: originOf never folded
// IDNA host spellings, so the same application recorded
// once by its punycode host and once by its Unicode host
// scoped to two origins — the anchored documents family
// and the floating document_id never met, and the second
// path vanished on host spelling alone. (reviewHost
// already folds exactly these spellings; it was unused.)
func TestReview20261228cPunycodeOriginMerges(t *testing.T) {
	for _, pair := range [][2]string{
		{"http://xn--mnchen-3ya.de/documents/42",
			"http://münchen.de/api/annotate"},
		{"http://münchen.de/documents/42",
			"http://xn--mnchen-3ya.de/api/annotate"},
		{"http://XN--MNCHEN-3YA.DE./documents/42",
			"http://münchen.de/api/annotate"},
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 200, "", ""),
			ex("alice", "POST", pair[1], 200, `{"document_id":42}`, ""),
		})
		if len(got) != 1 || got[0].Collection != "documents" ||
			len(got[0].Paths) != 1 {
			t.Errorf("hosts %s / %s families = %+v, want one documents family with one second path",
				pair[0], pair[1], got)
		}
	}
	// Positive controls: a genuinely different host, and
	// a homoglyph host, stay separate origins — folding
	// IDNA spellings must not merge distinct applications.
	for _, other := range []string{
		"http://other.de/api/annotate",
		"http://xn--mnchen-3ya.example/api/annotate",
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "http://münchen.de/documents/42", 200, "", ""),
			ex("alice", "POST", other, 200, `{"document_id":42}`, ""),
		})
		if len(got) != 0 {
			t.Errorf("other host %s families = %+v, want none", other, got)
		}
	}
	// Same-host ASCII control still attributes.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab.example/documents/42", 200, "", ""),
		ex("alice", "POST", "http://lab.example/api/annotate", 200, `{"document_id":42}`, ""),
	})
	if len(got) != 1 || len(got[0].Paths) != 1 {
		t.Errorf("same-host families = %+v, want one family with one second path", got)
	}
}
