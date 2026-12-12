package hpp

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, reqBody string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: reqBody}
}

func exCT(identity, method, url string, status int, reqBody, contentType string) models.Exchange {
	e := ex(identity, method, url, status, reqBody)
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: contentType},
	}
	return e
}

func find(entries []Entry, verdict, param, source string) *Entry {
	for i := range entries {
		if entries[i].Verdict == verdict && entries[i].Param == param && entries[i].Source == source {
			return &entries[i]
		}
	}
	return nil
}

func TestQuerySecurityDuplicateLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?id=1001&id=2002", 200, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictSecurityDuplicated || !e.Loud || e.Param != "id" ||
		e.Source != SourceQuery || e.MaxCopies != 2 || e.Hits != 1 ||
		e.Template != "/v1/orders" || e.Method != "GET" {
		t.Fatalf("entry wrong: %+v", e)
	}
	if strings.Contains(e.Detail(), "1001") || strings.Contains(e.Detail(), "2002") {
		t.Fatalf("detail must be value-free: %s", e.Detail())
	}
}

func TestQueryPlainDuplicateQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/search?colour=red&colour=blue", 200, ""),
	})
	e := find(entries, VerdictDuplicated, "colour", SourceQuery)
	if e == nil || e.Loud || len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestSameValueDuplicatesNotFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?id=1001&id=1001&id=1001", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/orders", 200, "role=viewer&role=viewer"),
		ex("alice", "POST", "https://api.example.test/v1/orders", 200, `{"admin": false, "admin": false}`),
		// Same value across query and body: also benign.
		ex("alice", "POST", "https://api.example.test/v1/orders?id=1001", 200, "id=1001"),
	})
	if len(entries) != 0 {
		t.Fatalf("same-value duplicates must not flag: %+v", entries)
	}
}

func TestManyCopiesBoundary(t *testing.T) {
	// Two different values: quiet. Three copies with a
	// differing value: loud many. Three copies where two
	// agree still counts — not every layer reads the same.
	two := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?tag=a&tag=b", 200, ""),
	})
	if e := find(two, VerdictDuplicated, "tag", SourceQuery); e == nil || e.Loud {
		t.Fatalf("two copies: %+v", two)
	}
	three := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?tag=a&tag=b&tag=c", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/y?tag=a&tag=a&tag=b", 200, ""),
	})
	if len(three) != 2 {
		t.Fatalf("three copies: %+v", three)
	}
	for _, e := range three {
		if e.Verdict != VerdictDuplicatedMany || !e.Loud || e.MaxCopies != 3 {
			t.Fatalf("many entry wrong: %+v", e)
		}
	}
	// A security parameter at 3+ copies stays the security
	// verdict (one entry, not two).
	sec := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?role=a&role=b&role=c", 200, ""),
	})
	if len(sec) != 1 || sec[0].Verdict != VerdictSecurityDuplicated || sec[0].MaxCopies != 3 {
		t.Fatalf("security many: %+v", sec)
	}
}

func TestSecurityNames(t *testing.T) {
	names := []string{"id", "user_id", "account_id", "tenant", "role",
		"admin", "amount", "price", "redirect", "url", "token", "owner"}
	for _, name := range names {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+name+"=aaa&"+name+"=bbb", 200, ""),
		})
		if e := find(entries, VerdictSecurityDuplicated, name, SourceQuery); e == nil || !e.Loud {
			t.Fatalf("%s must be loud security: %+v", name, entries)
		}
	}
	// Normalised spellings match; the recorded name is as sent.
	for _, name := range []string{"userId", "USER_ID", "account-id", "Role"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+name+"=aaa&"+name+"=bbb", 200, ""),
		})
		if e := find(entries, VerdictSecurityDuplicated, name, SourceQuery); e == nil {
			t.Fatalf("%s must match security list: %+v", name, entries)
		}
	}
	// Near misses do not: exact normalised match, no substring.
	for _, name := range []string{"identity", "roles", "tokenize", "owner_name", "urls"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+name+"=aaa&"+name+"=bbb", 200, ""),
		})
		if find(entries, VerdictSecurityDuplicated, name, SourceQuery) != nil {
			t.Fatalf("%s must not be security: %+v", name, entries)
		}
	}
}

func TestFormBodyDuplicates(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/transfer", 200,
			"amount=10&amount=9999&note=hello+world"),
		exCT("bob", "POST", "https://api.example.test/v1/profile", 201,
			"display=Al&display=Bo", "application/x-www-form-urlencoded; charset=utf-8"),
	})
	if e := find(entries, VerdictSecurityDuplicated, "amount", SourceBody); e == nil || !e.Loud {
		t.Fatalf("form amount: %+v", entries)
	}
	if e := find(entries, VerdictDuplicated, "display", SourceBody); e == nil || e.Loud {
		t.Fatalf("form display: %+v", entries)
	}
}

func TestJSONDuplicateKeys(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/users", 200,
			`{"name": "Al", "role": "viewer", "role": "admin"}`),
		exCT("alice", "POST", "https://api.example.test/v1/items", 200,
			`{"colour": "red", "colour": "blue", "colour": "green"}`,
			"application/json"),
	})
	if e := find(entries, VerdictSecurityDuplicated, "role", SourceJSON); e == nil || !e.Loud || e.MaxCopies != 2 {
		t.Fatalf("json role: %+v", entries)
	}
	if e := find(entries, VerdictDuplicatedMany, "colour", SourceJSON); e == nil || !e.Loud || e.MaxCopies != 3 {
		t.Fatalf("json colour: %+v", entries)
	}
}

func TestJSONNestedDuplicatesNotCounted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Duplicate keys only below the top level.
		ex("alice", "POST", "https://api.example.test/v1/x", 200,
			`{"outer": {"id": 1, "id": 2}, "list": [{"role": "a", "role": "b"}]}`),
		// Top-level array is not scanned at all.
		ex("alice", "POST", "https://api.example.test/v1/y", 200,
			`[{"id": 1, "id": 2}]`),
		// Braces and quotes inside strings are not structure.
		ex("alice", "POST", "https://api.example.test/v1/z", 200,
			`{"note": "}{\"id\": 1, \"id\": 2}", "id": 7}`),
	})
	if len(entries) != 0 {
		t.Fatalf("nested/array duplicates must not flag: %+v", entries)
	}
}

func TestJSONEscapedKeysAndValues(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// "i\u0064" is "id": escaped key collides with plain.
		ex("alice", "POST", "https://api.example.test/v1/x", 200,
			`{"id": 1, "i\u0064": 2}`),
		// Escaped value equal to plain spelling: same value.
		ex("alice", "POST", "https://api.example.test/v1/y", 200,
			`{"tag": "a", "tag": "\u0061"}`),
		// All escape spellings decode: \n vs literal newline
		// escape in the other copy, surrogate pair vs itself.
		ex("alice", "POST", "https://api.example.test/v1/z", 200,
			`{"tag": "x\ny", "tag": "x\ny", "face": "\ud83d\ude00", "face": "\ud83d\ude01"}`),
	})
	if e := find(entries, VerdictSecurityDuplicated, "id", SourceJSON); e == nil {
		t.Fatalf("escaped key: %+v", entries)
	}
	if find(entries, VerdictDuplicated, "tag", SourceJSON) != nil {
		t.Fatalf("equal escaped values must not flag: %+v", entries)
	}
	if e := find(entries, VerdictDuplicated, "face", SourceJSON); e == nil {
		t.Fatalf("surrogate-pair values differ: %+v", entries)
	}
}

func TestJSONValueKinds(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/a", 200,
			`{"n": 1, "n": 2, "b": true, "b": false, "z": null, "z": 0, "f": 1.5e3, "f": -0.25}`),
		// Composite copies differing only in formatting: same.
		ex("alice", "POST", "https://api.example.test/v1/b", 200,
			`{"cfg": {"a": 1}, "cfg": { "a" : 1 }, "arr": [1, 2], "arr": [1,2]}`),
		// Composite copies genuinely different: flagged.
		ex("alice", "POST", "https://api.example.test/v1/c", 200,
			`{"cfg": {"a": 1}, "cfg": {"a": 2}}`),
	})
	for _, param := range []string{"n", "b", "z", "f", "cfg"} {
		if find(entries, VerdictDuplicated, param, SourceJSON) == nil {
			t.Fatalf("%s must flag: %+v", param, entries)
		}
	}
	// cfg flags once (from /c), arr never.
	if e := find(entries, VerdictDuplicated, "cfg", SourceJSON); e.Hits != 1 {
		t.Fatalf("cfg hits: %+v", e)
	}
	if find(entries, VerdictDuplicated, "arr", SourceJSON) != nil {
		t.Fatalf("arr formatting-only difference must not flag: %+v", entries)
	}
}

func TestJSONMalformedIgnored(t *testing.T) {
	bodies := []string{
		`{"id": 1, "id": }`,              // missing value
		`{"id": 1, "id": 2`,              // unterminated object
		`{"id": 1, "id": 2} trailing`,    // trailing junk
		`{"id": 1, "id": 2,}`,            // trailing comma
		`{"id" 1, "id": 2}`,              // missing colon
		`{id: 1, "id": 2}`,               // unquoted key
		`{"id": "unterminated, "id": 2}`, // unterminated string
		`{"id": "bad\qescape", "id": 2}`, // invalid escape
		`{"id": tru, "id": 2}`,           // bad literal
		`{"id": 01, "id": 2}`,            // bad number (leading zero)
		`{"id": 1., "id": 2}`,            // bad fraction
		`{"id": 1e, "id": 2}`,            // bad exponent
		`{"id": -, "id": 2}`,             // lone minus
		`{"outer": {"id": 1, "id": 2}`,   // unterminated nested
		`{"outer": [1, 2}, "id": 1, "id": 2}`,
		`{} {"id": 1, "id": 2}`, // second document
		``,                      // empty (also not JSON-shaped)
		`{`,                     // lone brace
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			exCT("alice", "POST", "https://api.example.test/v1/x", 200, body, "application/json"),
		})
		if len(entries) != 0 {
			t.Fatalf("malformed %q must be ignored: %+v", body, entries)
		}
	}
	// Empty object and whitespace-only are fine, just quiet.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/x", 200, ` { } `),
		ex("alice", "POST", "https://api.example.test/v1/x", 200, "   "),
	})
	if len(entries) != 0 {
		t.Fatalf("empty bodies: %+v", entries)
	}
}

func TestCrossSourceCollision(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Security name, query vs form body: loud cross-source.
		ex("alice", "POST", "https://api.example.test/v1/transfer?amount=10", 200,
			"amount=9999"),
		// Security name, query vs JSON body: loud cross-source.
		ex("alice", "POST", "https://api.example.test/v1/users?role=viewer", 200,
			`{"role": "admin"}`),
		// Non-security: folds into quiet duplicated, query+body.
		ex("alice", "POST", "https://api.example.test/v1/search?colour=red", 200,
			"colour=blue"),
		// JSON number vs query string compares as written.
		ex("alice", "POST", "https://api.example.test/v1/items?id=1001", 200,
			`{"id": 2002}`),
	})
	if e := find(entries, VerdictCrossSource, "amount", SourceQueryBody); e == nil || !e.Loud || e.MaxCopies != 2 {
		t.Fatalf("cross amount: %+v", entries)
	}
	if e := find(entries, VerdictCrossSource, "role", SourceQueryBody); e == nil || !e.Loud {
		t.Fatalf("cross role: %+v", entries)
	}
	if e := find(entries, VerdictDuplicated, "colour", SourceQueryBody); e == nil || e.Loud {
		t.Fatalf("cross colour: %+v", entries)
	}
	if e := find(entries, VerdictCrossSource, "id", SourceQueryBody); e == nil {
		t.Fatalf("cross id json number: %+v", entries)
	}
	if len(entries) != 4 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestCrossSourceNotComparableOrSame(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// JSON object value cannot be compared with a query
		// string: no cross-source verdict.
		ex("alice", "POST", "https://api.example.test/v1/x?cfg=plain", 200,
			`{"cfg": {"a": 1}}`),
		// Same value both sides (JSON string vs query).
		ex("alice", "POST", "https://api.example.test/v1/y?role=viewer", 200,
			`{"role": "viewer"}`),
		// Name only on one side.
		ex("alice", "POST", "https://api.example.test/v1/z?role=viewer", 200,
			"note=hi"),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestRefusedOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?id=1&id=2", 400, ""),
		ex("bob", "GET", "https://api.example.test/v1/orders?id=3&id=4", 422, ""),
		// Same-value refused: not a duplicate shape at all.
		ex("alice", "GET", "https://api.example.test/v1/other?id=1&id=1", 400, ""),
		// Redirect and server error: neither served nor refusal.
		ex("alice", "GET", "https://api.example.test/v1/redir?id=1&id=2", 302, ""),
		ex("alice", "GET", "https://api.example.test/v1/boom?id=1&id=2", 500, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictRefusedOnly || e.Loud || e.Hits != 2 ||
		len(e.Identities) != 2 || len(e.Statuses) != 2 {
		t.Fatalf("refused entry wrong: %+v", e)
	}
	if !strings.Contains(e.Detail(), "refused") {
		t.Fatalf("detail: %s", e.Detail())
	}
}

func TestServedSuppressesRefusedOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?id=1&id=2", 400, ""),
		ex("alice", "GET", "https://api.example.test/v1/orders?id=1&id=2", 200, ""),
		// A different source of the same param stays refused-only.
		ex("alice", "POST", "https://api.example.test/v1/orders", 403, "id=1&id=2"),
		ex("alice", "POST", "https://api.example.test/v1/orders?id=1", 400, "id=2"),
	})
	if find(entries, VerdictSecurityDuplicated, "id", SourceQuery) == nil {
		t.Fatalf("served query duplicate missing: %+v", entries)
	}
	if find(entries, VerdictRefusedOnly, "id", SourceQuery) != nil {
		t.Fatalf("served shape must suppress refused twin: %+v", entries)
	}
	if find(entries, VerdictRefusedOnly, "id", SourceBody) == nil {
		t.Fatalf("body refused-only missing: %+v", entries)
	}
	if find(entries, VerdictRefusedOnly, "id", SourceQueryBody) == nil {
		t.Fatalf("cross refused-only missing: %+v", entries)
	}
}

func TestContentTypeRouting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Recorded content-type wins over body shape: a
		// form-shaped body sent as text/plain is not a form.
		exCT("alice", "POST", "https://api.example.test/v1/a", 200,
			"id=1&id=2", "text/plain"),
		// JSON content-type with a form-shaped body: not JSON.
		exCT("alice", "POST", "https://api.example.test/v1/b", 200,
			"id=1&id=2", "application/json"),
		// Vendor JSON type still counts as JSON.
		exCT("alice", "POST", "https://api.example.test/v1/c", 200,
			`{"id": 1, "id": 2}`, "application/vnd.api+json"),
		// No content-type, free-text body: not a form.
		ex("alice", "POST", "https://api.example.test/v1/d", 200,
			"hello world, id=1 and id=2"),
		// No content-type, flag-style pair without "=":
		// not strict form shape, ignored.
		ex("alice", "POST", "https://api.example.test/v1/e", 200,
			"id=1&id=2&flag"),
	})
	if len(entries) != 1 || entries[0].Source != SourceJSON {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestQueryParsingEdges(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Percent-encoded name decodes before matching.
		ex("alice", "GET", "https://api.example.test/v1/a?user%5Fid=1&user_id=2", 200, ""),
		// Encoded values compare decoded: %61 == a, so same.
		ex("alice", "GET", "https://api.example.test/v1/b?tag=%61&tag=a", 200, ""),
		// Malformed escape pair skipped, good pairs still read.
		ex("alice", "GET", "https://api.example.test/v1/c?tag=%zz&tag=a&tag=b", 200, ""),
		// Empty name and empty pairs skipped; flag without
		// "=" is an empty value.
		ex("alice", "GET", "https://api.example.test/v1/d?=x&&tag&tag=y", 200, ""),
		// "+" decodes to space in both copies.
		ex("alice", "GET", "https://api.example.test/v1/e?tag=a+b&tag=a%20b", 200, ""),
		// Fragment is not query.
		ex("alice", "GET", "https://api.example.test/v1/f?tag=a#tag=b", 200, ""),
	})
	if e := find(entries, VerdictSecurityDuplicated, "user_id", SourceQuery); e == nil {
		t.Fatalf("encoded name: %+v", entries)
	}
	tagEntries := 0
	for _, e := range entries {
		if e.Verdict == VerdictDuplicated && e.Param == "tag" {
			tagEntries++
		}
	}
	if tagEntries != 2 {
		t.Fatalf("tag should flag from /c and /d only: %+v", entries)
	}
	if len(entries) != 3 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestDedupeAndAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "GET", "https://api.example.test/v1/users/11111111-1111-1111-1111-111111111111/orders?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/users/22222222-2222-2222-2222-222222222222/orders?id=3&id=4&id=5", 201, ""),
		ex("alice", "GET", "https://api.example.test/v1/users/33333333-3333-3333-3333-333333333333/orders?id=6&id=7", 200, ""),
		// Same template, different method: separate entry.
		ex("alice", "POST", "https://api.example.test/v1/users/44444444-4444-4444-4444-444444444444/orders?id=8&id=9", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	var get *Entry
	for i := range entries {
		if entries[i].Method == "GET" {
			get = &entries[i]
		}
	}
	if get == nil || get.Hits != 3 || get.MaxCopies != 3 ||
		get.Template != "/v1/users/{id}/orders" ||
		strings.Join(get.Identities, ",") != "alice,bob" ||
		len(get.Statuses) != 2 || get.Statuses[0] != 200 || get.Statuses[1] != 201 {
		t.Fatalf("aggregated GET entry wrong: %+v", get)
	}
}

func TestSortingLoudFirst(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/aaa?tag=a&tag=b", 200, ""),       // quiet
		ex("alice", "GET", "https://api.example.test/v1/zzz?id=1&id=2", 200, ""),         // loud
		ex("alice", "POST", "https://api.example.test/v1/aaa?id=1&id=2", 200, ""),        // loud
		ex("alice", "GET", "https://api.example.test/v1/aaa?role=a&role=b", 200, ""),     // loud
		ex("alice", "GET", "https://api.example.test/v1/aaa?amount=1&amount=2", 200, ""), // loud
		ex("alice", "GET", "https://api.example.test/v1/aaa?amount=1&amount=2", 400, ""), // suppressed
		ex("alice", "GET", "https://api.example.test/v1/mmm?tag=a&tag=b", 400, ""),       // refused quiet
	})
	if len(entries) != 6 {
		t.Fatalf("entries=%+v", entries)
	}
	// Loud block first, ordered template/method/verdict/param.
	want := []struct{ template, method, param string }{
		{"/v1/aaa", "GET", "amount"},
		{"/v1/aaa", "GET", "role"},
		{"/v1/aaa", "POST", "id"},
		{"/v1/zzz", "GET", "id"},
		{"/v1/aaa", "GET", "tag"},
		{"/v1/mmm", "GET", "tag"},
	}
	for i, w := range want {
		e := entries[i]
		if e.Template != w.template || e.Method != w.method || e.Param != w.param {
			t.Fatalf("entry %d = %+v, want %v", i, e, w)
		}
		if i < 4 && !e.Loud {
			t.Fatalf("entry %d must be loud: %+v", i, e)
		}
		if i >= 4 && e.Loud {
			t.Fatalf("entry %d must be quiet: %+v", i, e)
		}
	}
}

func TestDetailValueFreeEveryVerdict(t *testing.T) {
	secret := "s3cr3t-value-xyz"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?token="+secret+"&token=other", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/b?token="+secret, 200, "token=other"),
		ex("alice", "GET", "https://api.example.test/v1/c?tag="+secret+"&tag=x&tag=y", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/d?tag="+secret+"&tag=x", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/e?tag="+secret+"&tag=x", 400, ""),
		ex("alice", "POST", "https://api.example.test/v1/f?tag="+secret, 200, "tag=x"),
	})
	if len(entries) != 6 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Detail(), "other") {
			t.Fatalf("detail leaks a value: %s", e.Detail())
		}
		if e.Detail() == "" {
			t.Fatalf("empty detail: %+v", e)
		}
	}
	// A hand-built entry with an unknown verdict still
	// renders the seen-count sentence.
	odd := Entry{Verdict: "hpp_future", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(odd.Detail(), "1 hit(s)") {
		t.Fatalf("unknown verdict detail: %s", odd.Detail())
	}
}

func TestEmptyAndCleanInput(t *testing.T) {
	if out := Analyze(nil); len(out) != 0 {
		t.Fatalf("nil input: %+v", out)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders?id=1", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/orders", 200, `{"id": 1, "role": "viewer"}`),
		ex("alice", "GET", "not a url at all", 200, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("clean traffic: %+v", entries)
	}
}
