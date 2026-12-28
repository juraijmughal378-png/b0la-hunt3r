package xloc

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: isIDName treats a trailing "uuid"
// (and "guid", which ends in "id") as an identifier name,
// but canonicalKey only stripped "ids"/"id", so user_uuid
// canonicalised to "useruu" and never matched user_id or
// the /users/<id> path resource — the cross-location
// ambiguity was invisible. A bare "uuid" likewise became
// "uu" instead of the bare "id".
func TestReview20261228UUIDGUIDNamesAggregate(t *testing.T) {
	uuid1 := "11111111-1111-4111-8111-111111111111"
	uuid2 := "22222222-2222-4222-8222-222222222222"
	for _, tc := range []struct {
		name string
		ex   models.Exchange
	}{
		{"path vs user_uuid query", ex("GET", "http://h/api/users/"+uuid1+"?user_uuid="+uuid2, "")},
		{"user_id query vs user_guid body", ex("PUT", "http://h/api/things?user_id="+uuid1, `{"user_guid":"`+uuid2+`"}`)},
		{"path vs bare uuid query", ex("GET", "http://h/api/orders/1043?uuid=1044", "")},
		{"path vs userUuid query", ex("GET", "http://h/api/users/"+uuid1+"?userUuid="+uuid2, "")},
	} {
		found := FindConflicts([]models.Exchange{tc.ex})
		if len(found) != 1 || found[0].Kind != KindCrossLocation {
			t.Errorf("%s: got %+v, want one cross-location conflict", tc.name, found)
		}
	}
	// The canonical parameter is the resource, not a
	// mangled "useruu".
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/users/"+uuid1+"?user_uuid="+uuid2, ""),
	})
	if len(found) == 1 && found[0].Parameter != "user" {
		t.Errorf("parameter = %q, want %q", found[0].Parameter, "user")
	}
	// Positive controls: the same value spelled via
	// user_uuid is no conflict, and the plain user_id
	// spelling still conflicts as before.
	found = FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/users/"+uuid1+"?user_uuid="+uuid1, ""),
	})
	if len(found) != 0 {
		t.Errorf("same UUID via user_uuid flagged: %+v", found)
	}
	found = FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/orders/1043?order_id=1044", ""),
	})
	if len(found) != 1 || found[0].Parameter != "order" {
		t.Errorf("positive control broken: %+v", found)
	}
}
