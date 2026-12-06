package differ

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func fakeJWT(t *testing.T) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice","exp":1999999999}`))
	return header + "." + payload + ".c2lnbmF0dXJl"
}

// Two fetches of the same object that differ only in rotating
// content (timestamps, counters, a session token, key order) must
// compare equal: that is the false-positive hole this package
// exists to close.
func TestDiffEqualAfterMasking(t *testing.T) {
	a := `{"id": 7, "title": "Post", "created_at": "2026-12-01T10:00:00Z", "updatedAt": "2026-12-02T11:00:00Z", "view_count": 41, "csrf_token": "aaaa1111", "author": {"id": 3, "name": "alice"}}`
	b := `{"author": {"name": "alice", "id": 3}, "csrf_token": "zzzz9999", "view_count": 97, "updatedAt": "2026-12-05T23:59:59Z", "created_at": "2026-12-03T08:30:00Z", "title": "Post", "id": 7}`
	if res := Diff(a, b); !res.Equal {
		t.Fatalf("expected equal after masking, got %+v", res.Differences)
	}
}

// A real content change survives masking and is reported at its
// structural path.
func TestDiffReportsRealChange(t *testing.T) {
	a := `{"id": 7, "owner_id": 3, "title": "Post"}`
	b := `{"id": 7, "owner_id": 4, "title": "Post"}`
	res := Diff(a, b)
	if res.Equal || len(res.Differences) != 1 {
		t.Fatalf("expected exactly one difference, got %+v", res)
	}
	d := res.Differences[0]
	if d.Path != "owner_id" || d.Kind != "changed" || d.A != "3" || d.B != "4" {
		t.Fatalf("unexpected difference: %+v", d)
	}
}

// The anti-subset pin: a response that carries LESS (a private
// field stripped for a non-owner) must NOT compare equal to the
// full response. Subset matching reclassified a genuine leak as
// public once already (shared-marking history); the differ
// refuses to repeat it.
func TestDiffStrippedFieldIsNotEqual(t *testing.T) {
	full := `{"id": 7, "title": "Post", "owner_email": "alice@example.com"}`
	stripped := `{"id": 7, "title": "Post"}`
	res := Diff(full, stripped)
	if res.Equal {
		t.Fatal("stripped response compared equal to the full one")
	}
	if len(res.Differences) != 1 || res.Differences[0].Kind != "removed" ||
		res.Differences[0].Path != "owner_email" {
		t.Fatalf("unexpected differences: %+v", res.Differences)
	}
	// And in the other direction: the extra field is "added".
	res = Diff(stripped, full)
	if res.Equal || len(res.Differences) != 1 || res.Differences[0].Kind != "added" {
		t.Fatalf("unexpected reverse differences: %+v", res.Differences)
	}
}

// Identifiers are signal: shape masking never applies under an
// ID-shaped key, and UUIDs are not shape-masked in JSON at all —
// a UUID is the canonical object ID, so two different UUIDs stay
// different wherever they appear. (A per-request UUID an API
// embeds shows up as one named difference: honest noise, next
// to the risk of masking a foreign object's ID into equality.)
func TestDiffIdentifiersAreNotMasked(t *testing.T) {
	a := `{"object_id": "3f6b8f2e-1234-4a5b-9c8d-0123456789ab", "ref": "3f6b8f2e-1234-4a5b-9c8d-0123456789ab"}`
	b := `{"object_id": "9c8d7e6f-5678-4b3a-a2b1-fedcba987654", "ref": "9c8d7e6f-5678-4b3a-a2b1-fedcba987654"}`
	res := Diff(a, b)
	if res.Equal || len(res.Differences) != 2 {
		t.Fatalf("expected both UUID differences, got %+v", res.Differences)
	}
	// The same UUID on both sides compares equal, of course.
	if res := Diff(a, a); !res.Equal {
		t.Fatalf("identical bodies must be equal, got %+v", res.Differences)
	}
}

// JWTs rotate per session and are masked — but a dotted string
// that is not a JWT (no alg header) is content and stays.
func TestDiffMasksJWTOnly(t *testing.T) {
	jwtA, jwtB := fakeJWT(t), fakeJWT(t)
	a := `{"token_hint": "` + jwtA + `", "filename": "archive.tar.gz"}`
	b := `{"token_hint": "` + jwtB + `", "filename": "archive.tar.gz"}`
	if res := Diff(a, b); !res.Equal {
		t.Fatalf("JWT rotation should be masked, got %+v", res.Differences)
	}
	c := `{"token_hint": "` + jwtA + `", "filename": "other.tar.gz"}`
	res := Diff(a, c)
	if res.Equal || len(res.Differences) != 1 || res.Differences[0].Path != "filename" {
		t.Fatalf("filename change must be reported, got %+v", res.Differences)
	}
}

// Epoch strings (seconds or millis) are timestamps and mask;
// under an ID key they are identifiers and do not.
func TestDiffEpochMasking(t *testing.T) {
	a := `{"ts": "1764750000", "order_id": "1764750001"}`
	b := `{"ts": "1799999999", "order_id": "1764750001"}`
	if res := Diff(a, b); !res.Equal {
		t.Fatalf("epoch rotation should be masked, got %+v", res.Differences)
	}
	c := `{"ts": "1764750000", "order_id": "1764750002"}`
	res := Diff(a, c)
	if res.Equal || len(res.Differences) != 1 || res.Differences[0].Path != "order_id" {
		t.Fatalf("order_id change must survive, got %+v", res.Differences)
	}
}

// Array structure: element changes carry [i] paths, and length
// changes report added/removed elements.
func TestDiffArrays(t *testing.T) {
	a := `{"items": [{"id": 1}, {"id": 2}, {"id": 3}]}`
	b := `{"items": [{"id": 1}, {"id": 9}]}`
	res := Diff(a, b)
	if res.Equal || len(res.Differences) != 2 {
		t.Fatalf("expected two differences, got %+v", res.Differences)
	}
	if res.Differences[0].Path != "items[1].id" || res.Differences[0].Kind != "changed" {
		t.Fatalf("unexpected first difference: %+v", res.Differences[0])
	}
	if res.Differences[1].Path != "items[2]" || res.Differences[1].Kind != "removed" {
		t.Fatalf("unexpected second difference: %+v", res.Differences[1])
	}
}

// Non-JSON bodies: shapes embedded in text are masked, real text
// changes are reported at the root.
func TestDiffTextBodies(t *testing.T) {
	a := "error at 2026-12-01T10:00:00Z for trace 3f6b8f2e-1234-4a5b-9c8d-0123456789ab"
	b := "error at 2026-12-05T23:59:59Z for trace 9c8d7e6f-5678-4b3a-a2b1-fedcba987654"
	if res := Diff(a, b); !res.Equal {
		t.Fatalf("text shapes should be masked, got %+v", res.Differences)
	}
	c := "fatal at 2026-12-01T10:00:00Z for trace 3f6b8f2e-1234-4a5b-9c8d-0123456789ab"
	res := Diff(a, c)
	if res.Equal || len(res.Differences) != 1 || res.Differences[0].Path != "$" {
		t.Fatalf("text change must be reported, got %+v", res.Differences)
	}
}

// A masked secret can never appear in a reported difference:
// the A/B excerpts carry normalised renderings only.
func TestDiffNeverLeaksMaskedValues(t *testing.T) {
	a := `{"csrf_token": "supersecretvalue1", "v": 1}`
	b := `{"csrf_token": "supersecretvalue2", "v": 2}`
	res := Diff(a, b)
	if res.Equal {
		t.Fatal("the v change must be reported")
	}
	for _, d := range res.Differences {
		if strings.Contains(d.A, "supersecret") || strings.Contains(d.B, "supersecret") {
			t.Fatalf("masked value leaked into difference: %+v", d)
		}
	}
}

// NormalizeBody is deterministic: same input, same rendering,
// and key order in the source does not matter.
func TestNormalizeBodyDeterministic(t *testing.T) {
	a := NormalizeBody(`{"b": 1, "a": {"y": 2, "x": 3}}`)
	b := NormalizeBody(`{"a": {"x": 3, "y": 2}, "b": 1}`)
	if a != b {
		t.Fatalf("normalisation not deterministic:\n%s\n%s", a, b)
	}
}

func benchBody(n int) string {
	var sb strings.Builder
	sb.WriteString(`{"items": [`)
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, `{"id": %d, "title": "post %d", "created_at": "2026-12-01T10:00:00Z", "view_count": %d, "author": {"id": %d, "name": "user%d"}}`,
			i+1, i+1, i*3, i+1, i+1)
	}
	sb.WriteString(`]}`)
	return sb.String()
}

func BenchmarkNormalizeBody(b *testing.B) {
	body := benchBody(50)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = NormalizeBody(body)
	}
}

func BenchmarkDiff(b *testing.B) {
	a := benchBody(50)
	other := strings.Replace(benchBody(50), `"view_count": 147`, `"view_count": 148`, 1)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Diff(a, other)
	}
}
