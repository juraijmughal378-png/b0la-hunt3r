package models

import (
	"strings"
	"testing"
)

// Wave 9: the shared endpoint-template redaction rule.
// Token-shaped segments fold to "{redacted}"; route words,
// slugs, filenames and ID shapes (numeric / UUID /
// 24-hex ObjectId — the caller's "{id}" rule) survive.

func TestIsTokenPathSegmentTokens(t *testing.T) {
	tokens := []string{
		// base64url >= 24, upper+lower+digit
		"Ab3dEf6hIjKlMnOpQrStUvWx",
		"xK9mQ2wZ8vN4pL7rT5yB3nM6qW1eR4tY7uI0oP",
		// hex >= 32 with letters (digest / token shape)
		"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
		"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
		// JWT-shaped, whole and glued to a prefix
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"auth-eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		// lower+digit at 32+ with distinct characters
		"q7w8e9r0t1y2u3i4o5p6a7s8d9f0g1h2",
		// upper+lower at 32+ with high entropy
		"AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEf",
		// percent-encoded token
		"Ab3dEf6hIjKlMnOpQrStUvWx%3D%3D",
		// name=value carrying a token value
		"session=Ab3dEf6hIjKlMnOpQrStUvWxYz01",
		// email-shaped account identifier
		"alice@example.test",
	}
	for _, segment := range tokens {
		if !IsTokenPathSegment(segment) {
			t.Errorf("IsTokenPathSegment(%q) = false, want token", segment)
		}
		if got := FoldPathSegment(segment); got != "{redacted}" {
			t.Errorf("FoldPathSegment(%q) = %q, want {redacted}", segment, got)
		}
	}
}

func TestIsTokenPathSegmentKeepsRouteStructure(t *testing.T) {
	keep := []string{
		"",
		"documents",
		"v2",
		"password-reset-confirmation",
		"account-recovery-settings",
		"my-long-article-title-2026",
		"PasswordResetConfirmationPage",
		"cross_identity_key_served",
		"deserialization_marker_served",
		"appsettings.Production.json",
		"report-2026-final.pdf",
		// ID shapes stay the caller's "{id}" decision
		"1043",
		"550e8400-e29b-41d4-a716-446655440000",
		"507f1f77bcf86cd799439011",
		// 22-char nano-id shape: under the 24 floor
		"LWqdNCx7kjfWsDSHoqx2TJ",
		// long but low distinct-character count
		"aaaabbbbccccddddeeee0123456789",
		"{id}",
		"{redacted}",
	}
	for _, segment := range keep {
		if IsTokenPathSegment(segment) {
			t.Errorf("IsTokenPathSegment(%q) = true, want kept", segment)
		}
		if got := FoldPathSegment(segment); got != segment {
			t.Errorf("FoldPathSegment(%q) = %q, want unchanged", segment, got)
		}
	}
}

func TestRedactPath(t *testing.T) {
	got := RedactPath("/api/reset/Ab3dEf6hIjKlMnOpQrStUvWx/confirm/1043")
	want := "/api/reset/{redacted}/confirm/1043"
	if got != want {
		t.Fatalf("RedactPath = %q, want %q", got, want)
	}
	if got := RedactPath("/api/documents/1043"); got != "/api/documents/1043" {
		t.Fatalf("RedactPath changed a clean path: %q", got)
	}
}

// FuzzFoldPathSegmentNeverEchoesTokenShape: for arbitrary
// segment text, folding is idempotent and a segment the
// rule calls a token never survives verbatim.
func FuzzFoldPathSegment(f *testing.F) {
	for _, seed := range []string{
		"documents",
		"Ab3dEf6hIjKlMnOpQrStUvWx",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
		"password-reset-confirmation",
		"%41b3dEf6hIjKlMnOpQrStUvWx",
		"alice@example.test",
		"a/b/c",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, segment string) {
		folded := FoldPathSegment(segment)
		if FoldPathSegment(folded) != folded {
			t.Fatalf("fold not idempotent: %q -> %q -> %q",
				segment, folded, FoldPathSegment(folded))
		}
		if IsTokenPathSegment(segment) && folded == segment {
			t.Fatalf("token segment survived verbatim: %q", segment)
		}
		if strings.Contains(folded, "/") && !strings.Contains(segment, "/") {
			t.Fatalf("fold introduced a slash: %q -> %q", segment, folded)
		}
	})
}

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"https://API.example.test/reset/Ab3dEf6hIjKlMnOpQrStUvWx?session=secret#frag": "https://api.example.test/reset/{redacted}",
		"https://user:pass@api.example.test/documents/1043":                           "https://api.example.test/documents/1043",
		"/api/documents/1043?x=1":                               "/api/documents/1043",
		"https://api.example.test":                              "https://api.example.test/",
		"https://api.example.test/%zz/Ab3dEf6hIjKlMnOpQrStUvWx": "/",
	}
	for raw, want := range cases {
		if got := RedactURL(raw); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", raw, got, want)
		}
	}
}
