package xloc

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 (2026-12-16): adversarial FP/TP/boundary cases.

// Session/token material is never an observation in any location:
// token-shaped names with compound spellings, a session resource
// in the path, and a bare id nested under a session object.
func TestHardeningSensitiveNamesNeverCollected(t *testing.T) {
	uuid1 := "11111111-1111-4111-8111-111111111111"
	uuid2 := "22222222-2222-4222-8222-222222222222"
	for _, e := range []models.Exchange{
		ex("GET", "http://h.test/api/x?csrfToken="+uuid1+"&csrfToken="+uuid2, ""),
		ex("GET", "http://h.test/api/x?access_token="+uuid1+"&access_token="+uuid2, ""),
		ex("GET", "http://h.test/api/sessions/"+uuid1+"?id="+uuid2, ""),
		ex("GET", "http://h.test/api/reset-token/"+uuid1+"?id="+uuid2, ""),
		ex("POST", "http://h.test/api/x", `{"session":{"id":"`+uuid1+`"},"id":"`+uuid2+`"}`),
		ex("POST", "http://h.test/api/x", `{"refreshToken":"`+uuid1+`","refresh_token":"`+uuid2+`"}`),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("exchange %+v produced %+v, want no sensitive observations", e, found)
		}
	}
	// Author ids are not auth material.
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://h.test/api/authors/7?author_id=8", ""),
	})
	if len(found) != 1 {
		t.Fatalf("author conflict = %+v, want 1", found)
	}
}

// The same identifier spelled differently is one value: UUID and
// ObjectId hex case, leading-zero integers, and a JSON 42.0 /
// big-integer body value against the query spelling.
func TestHardeningValueSpellingsAgree(t *testing.T) {
	for _, e := range []models.Exchange{
		ex("GET", "http://h.test/api/docs/AAAAAAAA-1111-4111-8111-111111111111?doc_id=aaaaaaaa-1111-4111-8111-111111111111", ""),
		ex("GET", "http://h.test/api/orders/0042?order_id=42", ""),
		ex("POST", "http://h.test/api/x?user_id=42", `{"user_id": 42.0}`),
		ex("POST", "http://h.test/api/x?user_id=12345678901234567890123", `{"user_id": 12345678901234567890123}`),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("exchange %+v produced %+v, want agreement", e, found)
		}
	}
}

// A nested path carries two resource ids by design, and bare ids
// under different body parents are different objects: neither is a
// duplicate-param. Aliased keys at one body level still are.
func TestHardeningNestedIDsAreNotDuplicates(t *testing.T) {
	for _, e := range []models.Exchange{
		ex("GET", "http://h.test/api/orgs/1/users/2", ""),
		ex("POST", "http://h.test/api/x", `{"user":{"id":1},"order":{"id":2}}`),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("exchange %+v produced %+v, want none", e, found)
		}
	}
	found := FindConflicts([]models.Exchange{
		ex("POST", "http://h.test/api/x", `{"user_id":1,"userId":2}`),
	})
	if len(found) != 1 || found[0].Kind != KindDuplicateParam {
		t.Fatalf("aliased body keys = %+v, want one duplicate-param", found)
	}
}

// Semicolon separators, an invalid escape sibling, bracket
// parameters and plural ids are real identifier carriers.
func TestHardeningCarrierSpellings(t *testing.T) {
	cases := []models.Exchange{
		ex("GET", "http://h.test/api/x?user_id=1;user_id=2", ""),
		ex("GET", "http://h.test/api/x?bad=%zz&user_id=1&user_id=2", ""),
		ex("GET", "http://h.test/api/x?user_id[]=1&user_id[]=2", ""),
		ex("GET", "http://h.test/api/users/7?user[id]=8", ""),
		ex("POST", "http://h.test/api/x", `{"ids":[1,2]}`),
		ex("POST", "http://h.test/api/x", `{"userIds":[1,2]}`),
		ex("GET", "http://h.test/api/companies/7?company_id=8", ""),
		ex("POST", "http://h.test/api/x?user_id=9", "\ufeff{\"user_id\": 10}"),
	}
	for _, e := range cases {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 1 {
			t.Fatalf("exchange %+v produced %+v, want one conflict", e, found)
		}
	}
}

// A value under an id name that is not identifier-shaped (control
// characters, a JWT, an over-long token) is never collected or
// printed; a short slug id still conflicts.
func TestHardeningNonIDValuesNeverPrinted(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	for _, e := range []models.Exchange{
		ex("GET", "http://h.test/api/x?user_id=1%0aFAKE&user_id=2", ""),
		ex("GET", "http://h.test/api/x?user_id="+jwt+"&user_id=2", ""),
		ex("GET", "http://h.test/api/x?user_id="+strings.Repeat("a", 200)+"&user_id=2", ""),
	} {
		found := FindConflicts([]models.Exchange{e})
		for _, c := range found {
			if strings.Contains(c.Detail(), "FAKE") || strings.Contains(c.Detail(), jwt) ||
				strings.Contains(c.Detail(), strings.Repeat("a", 100)) {
				t.Fatalf("non-id value printed: %s", c.Detail())
			}
		}
		if len(found) != 0 {
			t.Fatalf("exchange %+v produced %+v, want none", e, found)
		}
	}
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://h.test/api/users/alice-smith?user_id=bob-jones", ""),
	})
	// Path slug is not ID-shaped, so only the query slug is seen:
	// one location, no conflict. A slug duplicate does conflict.
	if len(found) != 0 {
		t.Fatalf("single slug = %+v", found)
	}
	found = FindConflicts([]models.Exchange{
		ex("GET", "http://h.test/api/x?user_id=alice-smith&user_id=bob-jones", ""),
	})
	if len(found) != 1 || found[0].Kind != KindDuplicateParam {
		t.Fatalf("slug duplicate = %+v, want duplicate-param", found)
	}
}
