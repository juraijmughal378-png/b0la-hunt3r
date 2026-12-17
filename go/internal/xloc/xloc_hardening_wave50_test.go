package xloc

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 50 (2026-12-17): adversarial spellings, benign
// shapes, determinism and boundary values. Each case below was
// confirmed against the pre-fix code first: sensitive names in
// obfuscated spellings leaked UUID values, a bare id matched
// every nested path resource, list-of-objects bodies flagged as
// duplicates, aliased arrays double-reported in input order, and
// a JSON exponent amplified into a 100k-digit printed value.

// Sensitive material stays uncollected however it is spelled:
// fullwidth, zero-width/control characters inside the name, and
// glued compounds (tokenid, sessiontoken, apikeyid). It also
// never leaks through Conflict.URL when another conflict in the
// same exchange triggers a report (session path segment, matrix
// jsessionid). Lookalike names (author, tokenizer, secretary)
// stay collectable.
func TestWave50SensitiveSpellingsNeverLeak(t *testing.T) {
	u1 := "11111111-1111-4111-8111-111111111111"
	u2 := "22222222-2222-4222-8222-222222222222"
	for _, e := range []models.Exchange{
		ex("GET", "http://h/api/x?ｔｏｋｅｎ="+u1+"&ｔｏｋｅｎ="+u2, ""),
		ex("GET", "http://h/api/x?sess\u200bion_id="+u1+"&sess\u200bion_id="+u2, ""),
		ex("GET", "http://h/api/x?sess%00ion_id="+u1+"&sess%00ion_id="+u2, ""),
		ex("GET", "http://h/api/x?sess%09ion_id="+u1+"&sess%09ion_id="+u2, ""),
		ex("GET", "http://h/api/x?tokenid="+u1+"&tokenid="+u2, ""),
		ex("GET", "http://h/api/x?sessiontoken="+u1+"&sessiontoken="+u2, ""),
		ex("GET", "http://h/api/x?apikeyid="+u1+"&apikeyid="+u2, ""),
		ex("GET", "http://h/api/x?authid="+u1+"&authid="+u2, ""),
		ex("GET", "http://h/api/x?usertoken="+u1+"&usertoken="+u2, ""),
		ex("GET", "http://h/api/ｓｅｓｓｉｏｎｓ/"+u1+"?id="+u2, ""),
		ex("GET", "http://h/api/sess\u200bions/"+u1+"?id="+u2, ""),
		ex("GET", "http://h/api/tokenid/"+u1+"?id="+u2, ""),
		ex("POST", "http://h/api/x?id="+u2, "{\"sess\u200bion\":{\"id\":\""+u1+"\"}}"),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("exchange %+v produced %+v, want no sensitive observations", e, found)
		}
	}
	// A real conflict elsewhere must not carry the secret in URL.
	for _, e := range []models.Exchange{
		ex("GET", "http://h/api/sessions/"+u1+"?order_id=1&order_id=2", ""),
		ex("GET", "http://h/api/orders/1043;jsessionid=SECRETVALUE?order_id=1&order_id=2", ""),
		ex("GET", "http://user:SECRETVALUE@h/api/orders/1043?order_id=1044&token=SECRETVALUE", ""),
	} {
		found := FindConflicts([]models.Exchange{e})
		if len(found) == 0 {
			t.Fatalf("exchange %+v produced no conflict, want the real one", e)
		}
		for _, c := range found {
			if strings.Contains(c.URL, u1) || strings.Contains(c.URL, "SECRETVALUE") ||
				strings.Contains(c.Detail(), "SECRETVALUE") {
				t.Fatalf("secret leaked in output: url=%q detail=%q", c.URL, c.Detail())
			}
		}
	}
	for _, e := range []models.Exchange{
		ex("GET", "http://h/api/authors/7?author_id=8", ""),
		ex("GET", "http://h/api/x?tokenizer_id=1&tokenizer_id=2", ""),
		ex("GET", "http://h/api/x?secretary_id=1&secretary_id=2", ""),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 1 {
			t.Fatalf("lookalike exchange %+v produced %+v, want 1", e, found)
		}
	}
}

// Obfuscated spellings of the same parameter/value aggregate
// instead of splitting or vanishing: fullwidth names and
// brackets, padded/signed/decimal/hex-case/braced/fullwidth-digit
// values, backslash and tab/newline URLs, dot segments and
// matrix parameters in the path.
func TestWave50SpellingsAggregate(t *testing.T) {
	u1 := "aaaaaaaa-1111-4111-8111-111111111111"
	agree := []models.Exchange{
		ex("GET", "http://h/api/x?user_id=%2042%20&user_id=42", ""),
		ex("POST", "http://h/api/x?user_id=42", `{"user_id":" 42 "}`),
		ex("GET", "http://h/api/x?user_id=%2B42&user_id=42", ""),
		ex("GET", "http://h/api/x?user_id=-0&user_id=0", ""),
		ex("GET", "http://h/api/x?user_id=42.0&user_id=42", ""),
		ex("GET", "http://h/api/x?user_id=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&user_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ""),
		ex("GET", "http://h/api/x?user_id={"+u1+"}&user_id="+u1, ""),
		ex("GET", "http://h/api/x?user_id=４２&user_id=42", ""),
		ex("GET", "http://h/api/orders/"+strings.Repeat("0", 100)+"42?order_id=42", ""),
	}
	for _, e := range agree {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("agreeing exchange %+v produced %+v, want none", e, found)
		}
	}
	conflict := []models.Exchange{
		ex("GET", "http://h/api/x?ｕｓｅｒ＿ｉｄ=1&user_id=2", ""),
		ex("GET", "http://h/api/users/7?ｕｓｅｒ［ｉｄ］=8", ""),
		ex("GET", "http://h/api/x?user_id=-42&user_id=-43", ""),
		ex("POST", "http://h/api/x?user_id=-42", `{"user_id":-43}`),
		ex("GET", "http://h/api/orders/42?order_id=%2043%20", ""),
		ex("GET", `http://h/api\orders\1043?order_id=1044`, ""),
		ex("GET", `http:\\h\api\orders\1043?order_id=1044`, ""),
		ex("GET", "http://h/api/orders/10\t43?order_id=1044", ""),
		ex("GET", "http://h/api/ord\ners/1043?order_id=1044", ""),
		ex("GET", "http://h/api/orders/./1043?order_id=1044", ""),
		ex("GET", "http://h/api/orders/x/../1043?order_id=1044", ""),
		ex("GET", "http://h/api/orders/1043;foo=bar?order_id=1044", ""),
		// Host spellings do not affect path/query inventory.
		ex("GET", "http://h./api/orders/1043?order_id=1044", ""),
		ex("GET", "http://h:80/api/orders/1043?order_id=1044", ""),
		ex("GET", "http://h:8080/api/orders/1043?order_id=1044", ""),
		ex("GET", "http://[::1]/api/orders/1043?order_id=1044", ""),
		ex("GET", "http://2130706433/api/orders/1043?order_id=1044", ""),
	}
	for _, e := range conflict {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 1 {
			t.Fatalf("conflicting exchange %+v produced %+v, want 1", e, found)
		}
	}
}

// Benign shapes stay quiet: a bare id agreeing with the innermost
// nested path resource, lists of objects each carrying their own
// id, a nested object id naming a different resource than the
// path, and words that merely end in "id". The same ambiguity
// spelled two ways (id + order_id) is one conflict, not two.
func TestWave50BenignShapesStayQuiet(t *testing.T) {
	for _, e := range []models.Exchange{
		ex("GET", "http://h/api/orgs/1/users/2?id=2", ""),
		ex("POST", "http://h/api/x", `{"items":[{"id":1},{"id":2}]}`),
		ex("POST", "http://h/api/x", `[{"user_id":1},{"user_id":2}]`),
		ex("POST", "http://h/api/x", `{"items":[{"user_id":1},{"user_id":2}]}`),
		ex("PUT", "http://h/api/orders/1", `{"user":{"id":2}}`),
		ex("GET", "http://h/api/x?pyramid=1&pyramid=2", ""),
		ex("GET", "http://h/api/x?squid=1&squid=2", ""),
	} {
		if found := FindConflicts([]models.Exchange{e}); len(found) != 0 {
			t.Fatalf("benign exchange %+v produced %+v, want none", e, found)
		}
	}
	// One ambiguity, two spellings: a single cross-location.
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://h/api/orders/1?id=2&order_id=2", ""),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation || found[0].Parameter != "order" {
		t.Fatalf("aliased spellings = %+v, want one cross-location on order", found)
	}
	// A nested object id does name its parent resource.
	found = FindConflicts([]models.Exchange{
		ex("PUT", "http://h/api/users/1", `{"user":{"id":2}}`),
	})
	if len(found) != 1 || found[0].Parameter != "user" {
		t.Fatalf("nested user id = %+v, want one conflict on user", found)
	}
	// A wrapper object id is the resource id.
	found = FindConflicts([]models.Exchange{
		ex("PUT", "http://h/api/orders/1", `{"data":{"id":2}}`),
	})
	if len(found) != 1 || found[0].Parameter != "order" {
		t.Fatalf("wrapper id = %+v, want one conflict on order", found)
	}
	// Identical aliased arrays are one batch signal.
	found = FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", `{"user_id":[1,2],"userId":[1,2]}`),
	})
	if len(found) != 1 || found[0].Kind != KindArrayID {
		t.Fatalf("identical arrays = %+v, want one array-id", found)
	}
}

// Output is deterministic under input reordering (JSON key order,
// query order), and identity/method padding or control characters
// cannot split or inject output lines.
func TestWave50DeterminismAndPadding(t *testing.T) {
	a := FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x?user_id=1&item_id=3", `{"user_id":[1,2],"userId":[3,4],"item_id":4}`),
	})
	b := FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x?item_id=3&user_id=1", `{"item_id":4,"userId":[3,4],"user_id":[1,2]}`),
	})
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatalf("reordering changed output:\n%+v\n%+v", a, b)
	}
	if len(a) == 0 {
		t.Fatalf("expected conflicts")
	}
	found := FindConflicts([]models.Exchange{
		{IdentityLabel: "  alice\nFAKE LINE  ", Method: " get\nFAKE ", URL: "http://h/api/orders/1?order_id=2", Status: 200},
	})
	if len(found) != 1 {
		t.Fatalf("found = %+v, want 1", found)
	}
	if strings.ContainsAny(found[0].IdentityLabel, "\n\r\t") ||
		found[0].IdentityLabel != strings.TrimSpace(found[0].IdentityLabel) {
		t.Fatalf("identity not sanitised: %q", found[0].IdentityLabel)
	}
	if strings.ContainsAny(found[0].Method, "\n\r\t ") || found[0].Method != "GET" {
		t.Fatalf("method not normalised: %q", found[0].Method)
	}
}

// Boundary and huge inputs: an over-long numeric is a token shape,
// not an ID (the slug cap's sibling); a JSON exponent must not
// amplify into a giant printed integer; deep nesting and
// malformed inputs yield nothing and never panic or leak.
func TestWave50BoundaryAndHuge(t *testing.T) {
	long := strings.Repeat("9", 200)
	for _, e := range []models.Exchange{
		ex("GET", "http://h/api/x?user_id="+long+"&user_id=2", ""),
		ex("GET", "http://h/api/orders/"+long+"?order_id=2", ""),
		ex("POST", "http://h/api/x", `{"user_id":1e100000,"userId":2}`),
		ex("POST", "http://h/api/x", `{"user_id":1e999999999,"userId":2}`),
		ex("POST", "http://h/api/x", strings.Repeat(`{"a":`, 10000)+`{"user_id":1}`+strings.Repeat("}", 10000)),
		ex("POST", "http://h/api/x", strings.Repeat("[", 10000)+`{"user_id":1}`+strings.Repeat("]", 10000)),
		ex("GET", "", ""),
		ex("GET", "http://h", strings.Repeat("x", 100000)),
		ex("GET", "http://h/api/x?user"+strings.Repeat("[a]", 50000)+"=1&user_id=2", ""),
	} {
		found := FindConflicts([]models.Exchange{e})
		for _, c := range found {
			if len(c.Detail()) > 1000 || strings.Contains(c.Detail(), long) {
				t.Fatalf("oversized value printed: detail len %d", len(c.Detail()))
			}
		}
		if len(found) != 0 {
			t.Fatalf("boundary exchange %.60q produced %+v, want none", e.URL+e.RequestBody, found)
		}
	}
	// A body conflict on an unparseable URL must not echo the URL.
	found := FindConflicts([]models.Exchange{
		ex("POST", "://bad?token=SECRETVALUE", `{"user_id":1,"userId":2}`),
	})
	if len(found) != 1 || strings.Contains(found[0].URL, "SECRETVALUE") {
		t.Fatalf("unparseable URL handling = %+v", found)
	}
	// A merely large integer ID (31 digits) is still an ID.
	found = FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x", `{"user_id":1e30,"userId":2}`),
	})
	if len(found) != 1 {
		t.Fatalf("1e30 conflict = %+v, want 1", found)
	}
}
