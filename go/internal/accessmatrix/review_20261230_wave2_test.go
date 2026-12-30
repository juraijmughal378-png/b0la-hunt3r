package accessmatrix

// Lane M wave2 2026-12-30: identity folding mismatch.
// ownership.normalizeLabel folds Cyrillic homoglyphs,
// fullwidth/math spellings, combining marks, and redacts
// email/secret/oversized labels to {redacted}~hash; the
// matrix's normalizeIdentityLabel claimed to fold
// "exactly as the ownership map does" but only dropped
// format characters and split on whitespace. An owner
// provisioned as "аlice" (Cyrillic а, allowed by the
// identities loader) or "alice@example.com" was learned
// by the map under the folded/redacted label, then the
// matrix derived that same roster label as a non-owner:
// the owner receiving their own object classified as
// policy_violation — a fabricated BOLA finding.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

func TestLaneMWave2OwnerLabelFoldingMatchesOwnership(t *testing.T) {
	owners := []string{
		"аlice",             // Cyrillic а
		"ａlice",             // fullwidth ａ
		"𝐚lice",             // mathematical bold a
		"álice",            // combining acute (Mn)
		"alice@example.com", // email label: map redacts
	}
	for _, owner := range owners {
		own := ownership.NewOwnershipMap()
		own.Observe(models.Exchange{
			IdentityLabel: owner, Method: "GET",
			URL:          "https://a.example/api/notes/42",
			Status:       200,
			ResponseBody: `{"id":42,"title":"private note","secret":"alice-secret"}`,
		})
		objects := own.AllObjects()
		if len(objects) == 0 {
			t.Fatalf("owner %q: map learned no objects", owner)
		}
		matrix, err := BuildAccessMatrix(own, []string{owner, "bob"}, nil)
		if err != nil {
			t.Fatalf("owner %q: %v", owner, err)
		}
		obj := objects[0]
		if got := matrix.Expected(owner, obj.ObjectID, obj.SourceEndpoint); got != Allowed {
			t.Errorf("owner %q (map owner %q): Expected = %q, want allowed",
				owner, obj.OwnerLabel, got)
		}
		// Positive control: a genuine non-owner stays denied
		// and still earns the violation verdict.
		if got := matrix.Expected("bob", obj.ObjectID, obj.SourceEndpoint); got != Denied {
			t.Errorf("owner %q: bob Expected = %q, want denied", owner, got)
		}
		if v := ClassifyAccess(matrix, obj, "bob", 200, true); v.Verdict != "policy_violation" {
			t.Errorf("owner %q: bob verdict = %q, want policy_violation", owner, v.Verdict)
		}
		if v := ClassifyAccess(matrix, obj, owner, 200, true); v.Verdict != "as_expected" {
			t.Errorf("owner %q: owner verdict = %q (%s), want as_expected",
				owner, v.Verdict, v.Detail)
		}
	}
}
