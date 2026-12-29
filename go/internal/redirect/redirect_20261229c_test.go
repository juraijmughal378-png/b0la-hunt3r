package redirect

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AX third pass: host/scheme folding in
// the redirect value. A fullwidth colon
// (https\uff1a//evil.example) is folded to the ASCII
// scheme separator by NFKC-normalising stacks, exactly
// like the fullwidth parameter names already folded;
// the value inventoried as a relative "other" shape.
func TestLaneAXFullwidthSchemeColon20261229c(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/login?next=https\uff1a//evil.example/phish", Status: 302,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictExternalObserved {
		t.Errorf("fullwidth colon: got %v, want one %s entry", es, VerdictExternalObserved)
	}
	// Positive controls: the fullwidth-colon spelling of
	// the own host stays same-host, and the plain
	// external spelling still counts.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/login?next=https\uff1a//app.example.test/dashboard", Status: 302,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictRelativeOnly {
		t.Errorf("own host fullwidth colon: got %v, want %s", es, VerdictRelativeOnly)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/login?next=https://evil.example/phish", Status: 302,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictExternalObserved {
		t.Errorf("plain: got %v, want %s", es, VerdictExternalObserved)
	}
}
