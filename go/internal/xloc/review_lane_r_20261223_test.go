package xloc

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane R adversarial review, 2026-12-23. Each case was
// confirmed against the pre-fix code first.

func TestReviewRMatrixParameterConflict(t *testing.T) {
	// ;order_id= on a path segment was invisible: the
	// matrix value was stripped with the segment and
	// never observed as a location.
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/orders/1043;order_id=1044", ""),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation ||
		found[0].Parameter != "order" {
		t.Fatalf("found = %+v, want cross-location order conflict", found)
	}
	// Agreeing matrix value is quiet; a sensitive matrix
	// name stays uncollected.
	u1 := "aaaaaaaa-1111-4111-8111-111111111111"
	u2 := "bbbbbbbb-2222-4222-8222-222222222222"
	for _, e := range []models.Exchange{
		ex("GET", "http://h/api/orders/1043;order_id=1043", ""),
		ex("GET", "http://h/api/orders/1043;jsessionid="+u1+"?order_id=1043", ""),
		ex("GET", "http://h/api/x;PHPSESSID="+u1+";PHPSESSID="+u2, ""),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("exchange %+v produced %+v, want none", e, found)
		}
	}
}

func TestReviewRSessionCookieNamesNeverCollected(t *testing.T) {
	u1 := "aaaaaaaa-1111-4111-8111-111111111111"
	u2 := "bbbbbbbb-2222-4222-8222-222222222222"
	// PHPSESSID, sid, connect.sid and jwt_id values
	// printed as duplicate-param conflicts.
	for _, name := range []string{"PHPSESSID", "sid", "connect.sid", "jwt_id", "sessid"} {
		e := ex("GET", "http://h/api/x?"+name+"="+u1+"&"+name+"="+u2, "")
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("%s produced %+v, want no sensitive observations", name, found)
		}
	}
	// Lookalikes stay collectable (pin).
	for _, e := range []models.Exchange{
		ex("GET", "http://h/api/x?consider_id=1&consider_id=2", ""),
		ex("GET", "http://h/api/x?residual_id=1&residual_id=2", ""),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 1 {
			t.Fatalf("lookalike %+v produced %+v, want 1", e, found)
		}
	}
}

func TestReviewRIdentityRedactionAndDetailScrub(t *testing.T) {
	found := FindConflicts([]models.Exchange{{
		IdentityLabel: "alice@example.com", Method: "GET",
		URL: "http://h/api/orders/1?order_id=2", Status: 200,
	}})
	if len(found) != 1 || strings.Contains(found[0].IdentityLabel, "@") ||
		!strings.Contains(found[0].IdentityLabel, "{redacted}~") {
		t.Fatalf("found = %+v, want redacted identity", found)
	}
	// Hand-built Detail printed parameter and values
	// verbatim, newline included.
	d := Conflict{Kind: KindCrossLocation, Parameter: "x\nFAKE",
		Locations: map[string][]string{"query": {"SHORTSECRET\nFAKE", "42"}}}.Detail()
	if strings.Contains(d, "\n") || strings.Contains(d, "FAKE") ||
		!strings.Contains(d, "42") {
		t.Fatalf("detail = %q", d)
	}
	// Encoded slash no longer forges the printed URL path.
	found = FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/orders/1043%2Fexport?order_id=1044", ""),
	})
	for _, c := range found {
		if strings.Contains(c.URL, "/1043/export") {
			t.Fatalf("url forged nested route: %q", c.URL)
		}
	}
}
