package differ

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

// hardeningJWT builds a JWT-shaped fixture with the given subject,
// so two fixtures genuinely differ (unlike a single fixed token).
// The signature segment is a placeholder, not a real signature.
func hardeningJWT(subject string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString(
		[]byte(fmt.Sprintf(`{"sub":%q,"exp":1999999999}`, subject)))
	return header + "." + payload + ".c2lnbmF0dXJl"
}

// Timestamps rotate between fetches of the same object and must
// normalise away in every shape the package claims to mask:
// ISO-8601 (Z, offset, fractional, space separator), epoch
// seconds/millis as strings, and numeric values under volatile
// timestamp keys.
func TestHardeningTimestampsNormalised(t *testing.T) {
	cases := []struct {
		name string
		a, b string
	}{
		{"iso zulu under generic key",
			`{"seen":"2026-12-01T10:00:00Z","id":7}`,
			`{"seen":"2026-12-15T23:59:59Z","id":7}`},
		{"iso with offset",
			`{"seen":"2026-12-01T10:00:00+05:00","id":7}`,
			`{"seen":"2026-12-15T10:00:00-08:00","id":7}`},
		{"iso fractional seconds",
			`{"seen":"2026-12-01T10:00:00.123456Z","id":7}`,
			`{"seen":"2026-12-15T10:00:00.999Z","id":7}`},
		{"iso space separator",
			`{"seen":"2026-12-01 10:00:00","id":7}`,
			`{"seen":"2026-12-15 10:00:00","id":7}`},
		{"epoch seconds string",
			`{"seen":"1764750000","id":7}`,
			`{"seen":"1799999999","id":7}`},
		{"epoch millis string",
			`{"seen":"1764750000000","id":7}`,
			`{"seen":"1799999999999","id":7}`},
		{"numeric under timestamp key",
			`{"timestamp":1764750000,"id":7}`,
			`{"timestamp":1799999999,"id":7}`},
		{"numeric under created_at key",
			`{"created_at":1764750000,"id":7}`,
			`{"created_at":1799999999,"id":7}`},
		{"camelCase updatedAt",
			`{"updatedAt":"2026-12-01T10:00:00Z","id":7}`,
			`{"updatedAt":"2026-12-15T10:00:00Z","id":7}`},
		{"nested and in array",
			`{"meta":{"fetched_at":"2026-12-01T10:00:00Z"},"items":[{"seen":"1764750000"}]}`,
			`{"meta":{"fetched_at":"2026-12-15T10:00:00Z"},"items":[{"seen":"1799999999"}]}`},
		{"iso embedded in text body",
			"generated 2026-12-01T10:00:00Z ok",
			"generated 2026-12-15T23:59:59Z ok"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if res := Diff(tc.a, tc.b); !res.Equal {
				t.Fatalf("timestamp rotation reported as diff: %+v", res.Differences)
			}
		})
	}
	// The mask placeholder, not either raw value, is what remains.
	if got := NormalizeBody(`{"seen":"2026-12-01T10:00:00Z"}`); !strings.Contains(got, MaskTime) {
		t.Fatalf("NormalizeBody = %s, want %s placeholder", got, MaskTime)
	}
}

// JWTs and session-bound tokens rotate per session and must
// normalise away — under generic keys (shape), under session
// field names (name), nested, and embedded in text bodies. The
// raw values must not survive normalisation.
func TestHardeningJWTAndSessionTokensNormalised(t *testing.T) {
	jwtA, jwtB := hardeningJWT("alice"), hardeningJWT("bob")
	if jwtA == jwtB {
		t.Fatal("fixture JWTs must differ")
	}
	cases := []struct {
		name string
		a, b string
	}{
		{"jwt under generic key",
			`{"hint":"` + jwtA + `","id":7}`,
			`{"hint":"` + jwtB + `","id":7}`},
		{"jwt nested",
			`{"auth":{"hint":"` + jwtA + `"}}`,
			`{"auth":{"hint":"` + jwtB + `"}}`},
		{"jwt in array",
			`{"hints":["` + jwtA + `"]}`,
			`{"hints":["` + jwtB + `"]}`},
		{"jwt embedded in text body",
			"token " + jwtA + " accepted",
			"token " + jwtB + " accepted"},
		{"csrf_token",
			`{"csrf_token":"fixture-csrf-aaaa","id":7}`,
			`{"csrf_token":"fixture-csrf-bbbb","id":7}`},
		{"xsrf token",
			`{"xsrf_token":"fixture-xsrf-aaaa","id":7}`,
			`{"xsrf_token":"fixture-xsrf-bbbb","id":7}`},
		{"nonce",
			`{"nonce":"fixture-nonce-aaaa","id":7}`,
			`{"nonce":"fixture-nonce-bbbb","id":7}`},
		{"session_token",
			`{"session_token":"fixture-session-aaaa","id":7}`,
			`{"session_token":"fixture-session-bbbb","id":7}`},
		{"authenticity_token",
			`{"authenticity_token":"fixture-auth-aaaa","id":7}`,
			`{"authenticity_token":"fixture-auth-bbbb","id":7}`},
		{"session token nested in array item",
			`{"forms":[{"csrf_token":"fixture-csrf-aaaa"}]}`,
			`{"forms":[{"csrf_token":"fixture-csrf-bbbb"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if res := Diff(tc.a, tc.b); !res.Equal {
				t.Fatalf("token rotation reported as diff: %+v", res.Differences)
			}
		})
	}
	normalised := NormalizeBody(`{"hint":"` + jwtA + `","csrf_token":"fixture-csrf-aaaa"}`)
	if strings.Contains(normalised, jwtA) || strings.Contains(normalised, "fixture-csrf-aaaa") {
		t.Fatalf("raw token survived normalisation: %s", normalised)
	}
	if !strings.Contains(normalised, MaskJWT) || !strings.Contains(normalised, MaskSession) {
		t.Fatalf("NormalizeBody = %s, want %s and %s placeholders", normalised, MaskJWT, MaskSession)
	}
}

// Counters move between fetches of the same object and must
// normalise away under every counter-shaped key, nested and in
// arrays, without masking neighbouring content.
func TestHardeningCountersNormalised(t *testing.T) {
	a := `{"id":7,"view_count":41,"likeCount":3,"count":10,"views":100,` +
		`"likes":5,"downloads":2,"meta":{"share_count":1},` +
		`"items":[{"id":1,"comment_count":0},{"id":2,"comment_count":9}]}`
	b := `{"id":7,"view_count":97,"likeCount":4,"count":11,"views":250,` +
		`"likes":6,"downloads":3,"meta":{"share_count":2},` +
		`"items":[{"id":1,"comment_count":1},{"id":2,"comment_count":10}]}`
	if res := Diff(a, b); !res.Equal {
		t.Fatalf("counter movement reported as diff: %+v", res.Differences)
	}
	// A counter-shaped key does not license masking its neighbours.
	c := strings.Replace(b, `"id":7`, `"id":8`, 1)
	res := Diff(a, c)
	if res.Equal || len(res.Differences) != 1 || res.Differences[0].Path != "id" {
		t.Fatalf("id change next to counters must be the only diff, got %+v", res.Differences)
	}
}

// Object identifiers are the signal: a different ID is a diff in
// every shape that would otherwise be shape-masked (UUID, long
// hex, epoch string, JWT), under id / *_id / uuid / *_uuid keys,
// nested, and inside arrays of objects.
func TestHardeningObjectIDsNotNormalised(t *testing.T) {
	jwtA, jwtB := hardeningJWT("alice"), hardeningJWT("bob")
	cases := []struct {
		name string
		a, b string
		path string
	}{
		{"numeric id", `{"id":7}`, `{"id":8}`, "id"},
		{"numeric owner_id", `{"owner_id":3}`, `{"owner_id":4}`, "owner_id"},
		{"uuid under object_id",
			`{"object_id":"3f6b8f2e-1234-4a5b-9c8d-0123456789ab"}`,
			`{"object_id":"9c8d7e6f-5678-4b3a-a2b1-fedcba987654"}`, "object_id"},
		{"uuid under uuid key",
			`{"uuid":"3f6b8f2e-1234-4a5b-9c8d-0123456789ab"}`,
			`{"uuid":"9c8d7e6f-5678-4b3a-a2b1-fedcba987654"}`, "uuid"},
		{"uuid under document_uuid",
			`{"document_uuid":"3f6b8f2e-1234-4a5b-9c8d-0123456789ab"}`,
			`{"document_uuid":"9c8d7e6f-5678-4b3a-a2b1-fedcba987654"}`, "document_uuid"},
		{"long hex under id",
			`{"id":"` + strings.Repeat("a", 64) + `"}`,
			`{"id":"` + strings.Repeat("b", 64) + `"}`, "id"},
		{"epoch string under order_id",
			`{"order_id":"1764750000"}`, `{"order_id":"1764750001"}`, "order_id"},
		{"jwt-shaped under id",
			`{"id":"` + jwtA + `"}`, `{"id":"` + jwtB + `"}`, "id"},
		{"nested author id",
			`{"author":{"id":3,"name":"alice"}}`,
			`{"author":{"id":4,"name":"alice"}}`, "author.id"},
		{"array item id",
			`{"items":[{"id":1},{"id":2}]}`,
			`{"items":[{"id":1},{"id":9}]}`, "items[1].id"},
		{"camelCase ownerId hex",
			`{"ownerId":"` + strings.Repeat("a", 32) + `"}`,
			`{"ownerId":"` + strings.Repeat("b", 32) + `"}`, "ownerId"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Diff(tc.a, tc.b)
			if res.Equal || len(res.Differences) != 1 {
				t.Fatalf("different object id must be exactly one diff, got %+v", res)
			}
			if d := res.Differences[0]; d.Path != tc.path || d.Kind != "changed" {
				t.Fatalf("unexpected difference: %+v, want path %q changed", d, tc.path)
			}
		})
	}
}

// IDs carried as an array under an ID-shaped key are still IDs:
// shape masking must not switch back on for the elements.
func TestHardeningIDArrayElementsNotNormalised(t *testing.T) {
	a := `{"id":["` + strings.Repeat("a", 32) + `","1764750000"]}`
	b := `{"id":["` + strings.Repeat("b", 32) + `","1764750001"]}`
	res := Diff(a, b)
	if res.Equal || len(res.Differences) != 2 {
		t.Fatalf("different ids in an id array must be two diffs, got %+v", res)
	}
}

// A canary marker (b0la-canary-<32 hex>, the canary package's
// format) is proof material: two different markers — or a marker
// present on only one side — must always be a diff, never masked
// as a rotating hex token, in JSON and in free text alike.
func TestHardeningCanaryMarkerDifferenceIsDiff(t *testing.T) {
	markerA := "b0la-canary-" + strings.Repeat("a", 32)
	markerB := "b0la-canary-" + strings.Repeat("b", 32)
	cases := []struct {
		name string
		a, b string
	}{
		{"json field",
			`{"id":7,"note":"` + markerA + `"}`,
			`{"id":7,"note":"` + markerB + `"}`},
		{"json embedded in longer string",
			`{"id":7,"note":"private ` + markerA + ` end"}`,
			`{"id":7,"note":"private ` + markerB + ` end"}`},
		{"json nested",
			`{"doc":{"body":"` + markerA + `"}}`,
			`{"doc":{"body":"` + markerB + `"}}`},
		{"marker present vs absent field",
			`{"id":7,"note":"` + markerA + `"}`,
			`{"id":7}`},
		{"free text body",
			"note body: " + markerA,
			"note body: " + markerB},
		{"free text marker vs no marker",
			"note body: " + markerA,
			"note body: redacted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if res := Diff(tc.a, tc.b); res.Equal {
				t.Fatalf("canary marker difference normalised away: %q vs %q", tc.a, tc.b)
			}
		})
	}
	// The same marker on both sides is, of course, equal.
	if res := Diff(`{"note":"`+markerA+`"}`, `{"note":"`+markerA+`"}`); !res.Equal {
		t.Fatalf("identical canary bodies must be equal, got %+v", res.Differences)
	}
}

// Key order is not content: deeply nested objects and objects
// inside arrays compare equal however their keys are ordered,
// while array order itself remains significant.
func TestHardeningNestedKeyOrderInsensitive(t *testing.T) {
	a := `{"z":1,"doc":{"title":"Post","meta":{"b":2,"a":{"y":[1,{"q":1,"p":2}],"x":3}}},` +
		`"items":[{"id":1,"name":"one","tags":{"b":true,"a":false}},{"id":2,"name":"two"}]}`
	b := `{"items":[{"tags":{"a":false,"b":true},"name":"one","id":1},{"name":"two","id":2}],` +
		`"doc":{"meta":{"a":{"x":3,"y":[1,{"p":2,"q":1}]},"b":2},"title":"Post"},"z":1}`
	if res := Diff(a, b); !res.Equal {
		t.Fatalf("key order reported as diff: %+v", res.Differences)
	}
	if NormalizeBody(a) != NormalizeBody(b) {
		t.Fatalf("normalised renderings differ for reordered keys:\n%s\n%s",
			NormalizeBody(a), NormalizeBody(b))
	}
	// Array order is content and must stay a diff.
	reordered := strings.Replace(b, `"items":[{"tags"`, `"items":[{"name":"two","id":2},{"tags"`, 1)
	reordered = strings.Replace(reordered, `},{"name":"two","id":2}]`, `}]`, 1)
	if res := Diff(a, reordered); res.Equal {
		t.Fatal("array reordering must be a diff")
	}
}

// largeBody builds a JSON body of roughly targetBytes with the
// rotating fields (timestamp, counter, csrf) that force real
// normalisation work on every item. variant shifts those fields
// so two variants differ only in masked content.
func largeBody(targetBytes, variant int) string {
	var sb strings.Builder
	sb.WriteString(`{"items":[`)
	for i := 0; sb.Len() < targetBytes; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb,
			`{"id":%d,"title":"post number %d with some body text","created_at":"2026-12-%02dT10:00:00Z","view_count":%d,"csrf_token":"fixture-csrf-%d-%d","author":{"id":%d,"name":"user%d"}}`,
			i+1, i+1, 1+(i+variant)%28, i*3+variant, variant, i, i+1, i+1)
	}
	sb.WriteString(`]}`)
	return sb.String()
}

// A ~100KB body must diff quickly, and scaling 4x must not cost
// ~16x (quadratic). Best-of-several timings keep scheduler noise
// from deciding the result; the bounds are deliberately generous
// — this is a blowup sanity check, not a benchmark.
func TestHardeningLargeBodyPerformance(t *testing.T) {
	smallA, smallB := largeBody(25_000, 0), largeBody(25_000, 1)
	largeA, largeB := largeBody(100_000, 0), largeBody(100_000, 1)
	if len(largeA) < 100_000 {
		t.Fatalf("large fixture is only %d bytes, want >= 100KB", len(largeA))
	}
	// Correctness first: the variants differ only in masked fields.
	if res := Diff(largeA, largeB); !res.Equal {
		t.Fatalf("100KB variants differing only in masked fields reported diffs: %+v",
			res.Differences[:min(3, len(res.Differences))])
	}

	// Warm up both sizes, then interleave the timed runs so
	// machine load during the test hits both sizes alike.
	_ = Diff(smallA, smallB)
	_ = Diff(largeA, largeB)
	smallTime, largeTime := time.Hour, time.Hour
	for i := 0; i < 5; i++ {
		start := time.Now()
		_ = Diff(smallA, smallB)
		if elapsed := time.Since(start); elapsed < smallTime {
			smallTime = elapsed
		}
		start = time.Now()
		_ = Diff(largeA, largeB)
		if elapsed := time.Since(start); elapsed < largeTime {
			largeTime = elapsed
		}
	}
	t.Logf("diff best-of-5: %d bytes in %v, %d bytes in %v (ratio %.2f)",
		len(smallA), smallTime, len(largeA), largeTime,
		float64(largeTime)/float64(smallTime))
	if largeTime > 2*time.Second {
		t.Fatalf("100KB diff took %v, want well under 2s", largeTime)
	}
	if ratio := float64(largeTime) / float64(smallTime); ratio > 12 {
		t.Fatalf("4x body cost %.2fx time (%v -> %v): quadratic blowup suspected",
			ratio, smallTime, largeTime)
	}
}
