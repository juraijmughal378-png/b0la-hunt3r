package xloc

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 19: a duplicated JSON object key is parameter
// pollution — first-wins and last-wins parsers disagree
// on the value — including escape-spelled duplicates and
// duplicates of a nested object. Same-value duplicates
// and list elements stay quiet.
func TestWave19DuplicateJSONKeys(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", `{"user_id":1,"user_id":2}`),
	})
	if len(found) != 1 || found[0].Kind != KindDuplicateParam ||
		found[0].Parameter != "user" ||
		fmt.Sprint(found[0].Locations["body"]) != "[1 2]" {
		t.Fatalf("duplicate key = %+v", found)
	}
	found = FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", `{"user_id":1,"user\u005fid":2}`),
	})
	if len(found) != 1 || found[0].Kind != KindDuplicateParam {
		t.Fatalf("escape-spelled duplicate key = %+v", found)
	}
	found = FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", `{"user":{"id":1},"user":{"id":2}}`),
	})
	if len(found) != 1 || found[0].Kind != KindDuplicateParam ||
		found[0].Parameter != "user" {
		t.Fatalf("duplicated nested object = %+v", found)
	}
	found = FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", `{"user_ids":[1,2],"user_ids":[3]}`),
	})
	if len(found) != 1 || found[0].Kind != KindArrayID ||
		fmt.Sprint(found[0].Locations["body"]) != "[1 2]" {
		t.Fatalf("duplicated array key = %+v", found)
	}
	for _, body := range []string{
		`{"user_id":1,"user_id":1}`,
		`{"items":[{"id":1},{"id":2}]}`,
		`{"user_id":1,"other_id":2}`,
	} {
		if found := FindConflicts([]models.Exchange{
			ex("POST", "http://h/api/x", body),
		}); len(found) != 0 {
			t.Fatalf("%s produced %+v, want none", body, found)
		}
	}
}

// Wave 19: one-time-code / cookie / nonce names are
// credential material in every location and spelling —
// the value may be the code itself, so it is never
// collected or printed.
func TestWave19CredentialNamesNeverCollected(t *testing.T) {
	for _, e := range []models.Exchange{
		ex("GET", "http://h/api/x?otp_id=123456&otp_id=654321", ""),
		ex("GET", "http://h/api/x?userOtpId=123456&user_otp_id=654321", ""),
		ex("GET", "http://h/api/x?cookie_id=abc123&cookie_id=def456", ""),
		ex("GET", "http://h/api/x?nonce_id=abc123&nonce_id=def456", ""),
		ex("POST", "http://h/api/x", `{"passcode_id":1234,"passcodeId":5678}`),
		ex("POST", "http://h/api/x", `{"totp_id":123456,"totpId":654321}`),
		ex("POST", "http://h/api/x", `{"bearer_id":"abc123","bearerId":"def456"}`),
		ex("GET", "http://h/api/cookies/111?cookie_id=222", ""),
		ex("POST", "http://h/api/x", `{"cookie":{"id":111},"cookie_id":222}`),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("%s %s produced %+v, want none", e.URL, e.RequestBody, found)
		}
	}
}

// Wave 19: an array of opaque IDs under a plural
// resource name is the batch shape (the scalar rule),
// nested arrays flatten, and a GraphQL variables/input
// envelope's bare id names the path resource.
func TestWave19ArrayAndEnvelopeShapes(t *testing.T) {
	uuid1 := "11111111-1111-1111-1111-111111111111"
	uuid2 := "22222222-2222-2222-2222-222222222222"
	found := FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x",
			`{"users":["`+uuid1+`","`+uuid2+`"]}`),
	})
	if len(found) != 1 || found[0].Kind != KindArrayID ||
		found[0].Parameter != "user" {
		t.Fatalf("plural opaque array = %+v", found)
	}
	found = FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", `{"user_ids":[[1,2],[3]]}`),
	})
	if len(found) != 1 || found[0].Kind != KindArrayID ||
		fmt.Sprint(found[0].Locations["body"]) != "[1 2 3]" {
		t.Fatalf("nested array = %+v", found)
	}
	// A mixed array under a non-ID name is not the batch
	// shape: the plain element needs an ID-shaped name.
	if found := FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", `{"users":["`+uuid1+`",42]}`),
	}); len(found) != 0 {
		t.Fatalf("mixed array produced %+v, want none", found)
	}
	for _, body := range []string{
		`{"variables":{"id":1044}}`,
		`{"input":{"id":1044}}`,
	} {
		found = FindConflicts([]models.Exchange{
			ex("POST", "http://h/api/orders/1043", body),
		})
		if len(found) != 1 || found[0].Kind != KindCrossLocation ||
			found[0].Parameter != "order" {
			t.Fatalf("%s = %+v", body, found)
		}
	}
}

// Wave 19: an encoded %2F stays data inside one path
// segment instead of forging a nested resource, while
// percent-encoded digits and dot segments still read as
// the ID / traversal a server resolves.
func TestWave19EncodedPathSegments(t *testing.T) {
	if found := FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/orders/1043%2Fitems%2F55?item_id=56", ""),
	}); len(found) != 0 {
		t.Fatalf("%%2F forged a nested path: %+v", found)
	}
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/orders/%31%30%34%33?order_id=1044", ""),
	})
	if len(found) != 1 || found[0].Parameter != "order" ||
		fmt.Sprint(found[0].Locations["path"]) != "[1043]" {
		t.Fatalf("encoded digits = %+v", found)
	}
	found = FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/orders/1043/%2e%2e/items/55?item_id=56", ""),
	})
	if len(found) != 1 || found[0].Parameter != "item" {
		t.Fatalf("encoded dot segment = %+v", found)
	}
}

// Wave 19: identity/method output carries no control or
// ANSI bytes and stays capped; value sets and oversized
// bodies/URLs are bounded.
func TestWave19OutputAndSizeBounds(t *testing.T) {
	found := FindConflicts([]models.Exchange{{
		IdentityLabel: "alice\x1b[31mRED\x00" + strings.Repeat("x", 500),
		Method:        "G\x1bET",
		URL:           "http://h/api/orders/1?order_id=2",
		Status:        200,
	}})
	if len(found) != 1 {
		t.Fatalf("found = %+v", found)
	}
	if strings.ContainsAny(found[0].IdentityLabel, "\x00\x1b") ||
		len([]rune(found[0].IdentityLabel)) > 128 ||
		strings.ContainsAny(found[0].Method, "\x00\x1b") {
		t.Fatalf("unsanitised label/method: %q %q",
			found[0].IdentityLabel, found[0].Method)
	}

	var query strings.Builder
	for i := 1; i <= 300; i++ {
		fmt.Fprintf(&query, "user_id=%d&", i)
	}
	found = FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/x?"+query.String(), ""),
	})
	if len(found) != 1 || len(found[0].Locations["query"]) > maxDistinctValues ||
		len(found[0].Detail()) > 2048 {
		t.Fatalf("value set unbounded: %+v detail %d",
			found, len(found[0].Detail()))
	}

	// An oversized body is not scanned; an oversized URL
	// yields no path/query observations and no echoed URL,
	// while a body conflict still reports.
	bigBody := `{"user_id":1,"userId":2,"pad":"` +
		strings.Repeat("x", maxBodyScan) + `"}`
	if found := FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", bigBody),
	}); len(found) != 0 {
		t.Fatalf("oversized body scanned: %+v", found)
	}
	bigURL := "http://h/api/orders/1?order_id=2&pad=" +
		strings.Repeat("x", maxURLScan)
	found = FindConflicts([]models.Exchange{
		ex("POST", bigURL, `{"user_id":1,"userId":2}`),
	})
	if len(found) != 1 || found[0].Parameter != "user" || found[0].URL != "" {
		t.Fatalf("oversized URL handling = %+v", found)
	}
}
