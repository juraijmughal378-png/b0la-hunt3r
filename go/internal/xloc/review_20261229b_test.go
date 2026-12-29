package xloc

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AO second pass: an identifier carried
// in a nested-wrapper form/query spelling
// (data[user_id]=99, payload[user][id]=99, data[id]=99 —
// the nested params hash Rails/PHP parsers build) names
// the same user parameter the JSON wrapper spellings
// ({"data":{"user_id":99}}) already name. Gluing the
// wrapper onto the field name (data_user_id) canonicalised
// it to a different parameter, so the conflict with the
// path id was invisible.
func TestReview20261229bBracketWrappedID(t *testing.T) {
	for _, body := range []string{
		"data[user_id]=99",
		"payload[user][id]=99",
		"data[id]=99",
	} {
		found := FindConflicts([]models.Exchange{
			ex("PUT", "http://lab/api/users/42?user_id=42", body),
		})
		if len(found) != 1 || found[0].Kind != KindCrossLocation ||
			found[0].Parameter != "user" {
			t.Fatalf("body %q: conflicts = %+v, want one cross-location user conflict", body, found)
		}
		if got := found[0].Locations["body"]; len(got) != 1 || got[0] != "99" {
			t.Fatalf("body %q: body values = %v, want [99]", body, got)
		}
	}
	// The query spelling of the same wrapper conflicts too.
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://lab/api/users/42?data[user_id]=99", ""),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation ||
		found[0].Parameter != "user" {
		t.Fatalf("wrapped query conflicts = %+v, want one cross-location user conflict", found)
	}
	// Positive controls: the same value under the wrapper
	// is no conflict; a sensitive wrapper or field is
	// never collected, wrapper or not; and the plain
	// resource spelling user[id]=99 still conflicts.
	for _, body := range []string{
		"data[user_id]=42",
		"session[user_id]=99",
		"data[session_id]=99",
	} {
		found := FindConflicts([]models.Exchange{
			ex("PUT", "http://lab/api/users/42?user_id=42", body),
		})
		if len(found) != 0 {
			t.Fatalf("body %q: conflicts = %+v, want none", body, found)
		}
	}
	found = FindConflicts([]models.Exchange{
		ex("PUT", "http://lab/api/users/42?user_id=42", "user[id]=99"),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation {
		t.Fatalf("user[id] control conflicts = %+v, want one cross-location", found)
	}
}
