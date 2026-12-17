package hpp

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 50 hardening (2026-12-17): case-variant spellings,
// cross-source JSON scalar comparison, identity/method
// padding, encoded lookalikes, BOM/edge whitespace, and
// secret-shaped parameter names.

func TestWave50CaseVariantDuplicatesAggregate(t *testing.T) {
	// ID/id are the same parameter to case-insensitive
	// layers (ASP.NET/IIS, many WAFs); a case-split pair
	// with different values is the classic HPP shape and
	// must not be invisible merely because the spellings
	// differ in case.
	for _, tc := range []struct {
		name string
		ex   models.Exchange
		src  string
	}{
		{"query", ex("alice", "GET", "https://api.example.test/v1/x?ID=1&id=2", 200, ""), SourceQuery},
		{"form", ex("alice", "POST", "https://api.example.test/v1/x", 200, "Id=1&iD=2"), SourceBody},
		{"json", ex("alice", "POST", "https://api.example.test/v1/x", 200, `{"ID":1,"id":2}`), SourceJSON},
		{"cross", ex("alice", "POST", "https://api.example.test/v1/x?ID=1", 200, "id=2"), SourceQueryBody},
	} {
		entries := Analyze([]models.Exchange{tc.ex})
		if len(entries) != 1 || !entries[0].Loud || entries[0].Source != tc.src ||
			strings.ToLower(entries[0].Param) != "id" {
			t.Errorf("%s: entries=%+v, want one loud id entry in %s", tc.name, entries, tc.src)
		}
	}
	// Same value in different cases is still benign.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?ID=1&id=1", 200, ""),
	}); len(entries) != 0 {
		t.Errorf("same-value case variants must stay quiet: %+v", entries)
	}
	// Spellings aggregate across exchanges, a served shape
	// suppresses its refused case-variant twin, and the
	// recorded Param spelling is input-order independent.
	in := []models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?id=1&ID=2", 200, ""),
		ex("bob", "GET", "https://api.example.test/v1/x?Id=3&iD=4", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/x?ID=1&id=2", 400, ""),
	}
	base := Analyze(in)
	if len(base) != 1 || base[0].Hits != 2 || base[0].Verdict != VerdictSecurityDuplicated {
		t.Fatalf("case variants must aggregate into one served entry: %+v", base)
	}
	rev := []models.Exchange{in[2], in[1], in[0]}
	if got := Analyze(rev); !reflect.DeepEqual(got, base) {
		t.Fatalf("reordered input differs:\n%+v\n%+v", got, base)
	}
}

func TestWave50CrossSourceJSONScalarSameValueQuiet(t *testing.T) {
	// A query string and a JSON scalar carrying the same
	// value are the same copy, whatever JSON type spelled
	// it: ?id=1 with {"id":1} is benign, not a collision.
	quiet := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/a?id=1", 200, `{"id":1}`),
		ex("alice", "POST", "https://api.example.test/v1/b?admin=true", 200, `{"admin":true}`),
		ex("alice", "POST", "https://api.example.test/v1/c?id=null", 200, `{"id":null}`),
		ex("alice", "POST", "https://api.example.test/v1/d?id=1", 200, `{"id":"1"}`),
	}
	if entries := Analyze(quiet); len(entries) != 0 {
		t.Errorf("same-value query/JSON-scalar pairs must stay quiet: %+v", entries)
	}
	// Genuinely different values still collide, and a
	// number spelled differently (1 vs 1.0) stays the
	// conservative as-written reading.
	for _, tc := range []struct{ url, body string }{
		{"https://api.example.test/v1/x?id=2", `{"id":1}`},
		{"https://api.example.test/v1/x?id=1", `{"id":1.0}`},
		{"https://api.example.test/v1/x?admin=false", `{"admin":true}`},
	} {
		entries := Analyze([]models.Exchange{ex("alice", "POST", tc.url, 200, tc.body)})
		if e := find(entries, VerdictCrossSource, strings.Split(strings.Split(tc.url, "?")[1], "=")[0], SourceQueryBody); e == nil || !e.Loud {
			t.Errorf("%s + %s: entries=%+v, want loud cross-source", tc.url, tc.body, entries)
		}
	}
}

func TestWave50IdentityMethodPaddingAndInjection(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice ", " get ", "https://api.example.test/v1/x?id=1&id=2", 200, ""),
		ex("alice", "\tGET\n", "https://api.example.test/v1/x?id=3&id=4", 201, ""),
		ex("alice\nforged: served", "G\x00ET", "https://api.example.test/v1/x?id=5&id=6", 200, ""),
		ex("   ", "GET", "https://api.example.test/v1/x?id=7&id=8", 200, ""),
		ex("", "GET", "https://api.example.test/v1/x?id=9&id=10", 400, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("padded method/identity must aggregate, refused twin suppressed: %+v", entries)
	}
	e := entries[0]
	if e.Method != "GET" || e.Hits != 4 {
		t.Fatalf("entry wrong: %+v", e)
	}
	for _, id := range e.Identities {
		if id == "" || strings.TrimSpace(id) != id || strings.ContainsAny(id, "\r\n\x00") {
			t.Errorf("identity not cleaned: %q in %+v", id, e.Identities)
		}
	}
	if strings.ContainsAny(e.Detail(), "\r\n") {
		t.Errorf("Detail must be one line, identity injected a break: %q", e.Detail())
	}
	// Padded / control / zero-width parameter spellings
	// are the same parameter after cleaning.
	for _, rawURL := range []string{
		"https://api.example.test/v1/y?%20id%20=1&id=2",
		"https://api.example.test/v1/y?i%00d=1&id=2",
		"https://api.example.test/v1/y?i%E2%80%8Bd=1&id=2", // zero-width space
	} {
		got := Analyze([]models.Exchange{ex("alice", "GET", rawURL, 200, "")})
		if len(got) != 1 || got[0].Verdict != VerdictSecurityDuplicated || got[0].Param != "id" {
			t.Errorf("%s: entries=%+v, want loud id duplicate", rawURL, got)
		}
	}
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/y", 200, `{" id ":1,"id":2}`),
	})
	if len(got) != 1 || got[0].Param != "id" || got[0].Source != SourceJSON {
		t.Errorf("padded JSON key: %+v", got)
	}
}

func TestWave50EncodedAndLookalikeShapesStayQuiet(t *testing.T) {
	// Separators that are encoded, or are not separators
	// at all, do not create a second copy.
	quiet := []models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?id=1;id=2", 200, ""),               // ';' is value content
		ex("alice", "GET", "https://api.example.test/v1/b?id=1%26id%3D2", 200, ""),           // encoded & and =
		ex("alice", "GET", "https://api.example.test/v1/c?id%3D1&id=2", 200, ""),             // name is "id=1"
		ex("alice", "GET", "https://api.example.test/v1/d?id[0]=1&id[1]=2", 200, ""),         // array elements
		ex("alice", "POST", "https://api.example.test/v1/e", 200, "id=1;id=2"),               // form ';' likewise
		ex("alice", "GET", "https://api.example.test/v1/f?user%255Fid=1&user_id=1", 200, ""), // double-encoded, distinct name
	}
	if entries := Analyze(quiet); len(entries) != 0 {
		t.Errorf("lookalikes must stay quiet: %+v", entries)
	}
	// Bracket/array spellings are ordinary multi-value
	// shapes: quiet inventory at most, never loud, and a
	// double-encoded name is not the security parameter.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?id[]=1&id[]=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/b?user[id]=1&user[id]=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/c?user%255Fid=1&user%255Fid=2", 200, ""),
	})
	if len(entries) != 3 {
		t.Fatalf("entries=%+v, want 3 quiet", entries)
	}
	for _, e := range entries {
		if e.Loud || e.Verdict != VerdictDuplicated {
			t.Errorf("bracket/encoded spelling must stay quiet: %+v", e)
		}
	}
}

func TestWave50BOMAndBodyEdgeWhitespace(t *testing.T) {
	// A UTF-8 BOM is transport dressing some JSON parsers
	// accept; it must not hide duplicate keys, with or
	// without a recorded content-type.
	for _, e := range []models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/a", 200, "\ufeff{\"id\":1,\"id\":2}"),
		exCT("alice", "POST", "https://api.example.test/v1/b", 200, "\ufeff{\"id\":1,\"id\":2}", "application/json"),
	} {
		if got := Analyze([]models.Exchange{e}); find(got, VerdictSecurityDuplicated, "id", SourceJSON) == nil {
			t.Errorf("BOM JSON body %q: entries=%+v", e.RequestBody, got)
		}
	}
	// Edge whitespace on a recorded form body is likewise
	// dressing: same values stay benign, different values
	// still flag.
	if got := Analyze([]models.Exchange{
		exCT("alice", "POST", "https://api.example.test/v1/c", 200, "id=1&id=1\r\n", "application/x-www-form-urlencoded"),
		ex("alice", "POST", "https://api.example.test/v1/d", 200, "\n id=1&id=1 \n"),
	}); len(got) != 0 {
		t.Errorf("form edge whitespace invented a difference: %+v", got)
	}
	if got := Analyze([]models.Exchange{
		exCT("alice", "POST", "https://api.example.test/v1/c", 200, "id=1&id=2\r\n", "application/x-www-form-urlencoded"),
	}); find(got, VerdictSecurityDuplicated, "id", SourceBody) == nil {
		t.Errorf("different form values with CRLF must flag: %+v", got)
	}
	// JSON composite copies differing only in string
	// escape spelling are the same value.
	if got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/e", 200, `{"id":["\u0061"],"id":["a"]}`),
	}); len(got) != 0 {
		t.Errorf("escape-spelling composite must stay quiet: %+v", got)
	}
	if got := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/e", 200, `{"id":["\u0061"],"id":["b"]}`),
	}); find(got, VerdictSecurityDuplicated, "id", SourceJSON) == nil {
		t.Errorf("different composite must flag: %+v", got)
	}
}

func TestWave50SecretShapedParamNameAndHugeInputs(t *testing.T) {
	// A token-shaped parameter NAME is a value in
	// disguise; it must not ride into Param or Detail.
	secretName := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepartvalue"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?"+secretName+"=1&"+secretName+"=2", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/y", 200,
			`{"`+secretName+`":1,"`+secretName+`":2}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Param, secretName) || strings.Contains(e.Detail(), secretName) ||
			strings.Contains(e.Detail(), "eyJ") {
			t.Errorf("secret-shaped param name leaked: %+v detail=%s", e, e.Detail())
		}
	}
	// Huge copy counts and values: counted exactly, and
	// the value never surfaces.
	var q strings.Builder
	q.WriteString("https://api.example.test/v1/big?")
	for i := 0; i < 5000; i++ {
		if i > 0 {
			q.WriteByte('&')
		}
		q.WriteString("token=s3cr3t-huge-value-")
		q.WriteString(strings.Repeat("x", i%7))
	}
	big := Analyze([]models.Exchange{ex("alice", "GET", q.String(), 200, "")})
	if len(big) != 1 || big[0].MaxCopies != 5000 || big[0].Verdict != VerdictSecurityDuplicated {
		t.Fatalf("huge duplicate wrong: %+v", big)
	}
	if strings.Contains(big[0].Detail(), "s3cr3t") {
		t.Errorf("huge value leaked: %s", big[0].Detail())
	}
	// Many distinct parameters: deterministic under
	// reordering of exchanges.
	var in []models.Exchange
	for i := 0; i < 50; i++ {
		in = append(in, ex("alice", "GET",
			"https://api.example.test/v1/m?tag"+strings.Repeat("a", i%5)+"=1&tag"+strings.Repeat("a", i%5)+"=2", 200, ""))
	}
	base := Analyze(in)
	rev := make([]models.Exchange, len(in))
	for i, e := range in {
		rev[len(in)-1-i] = e
	}
	if got := Analyze(rev); !reflect.DeepEqual(got, base) {
		t.Fatalf("many-param reorder differs:\n%+v\n%+v", got, base)
	}
}
