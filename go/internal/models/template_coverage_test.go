package models

import (
	"testing"
)

// Coverage tests for the token-shape edge branches the
// main suite does not reach: glued-but-invalid JWTs,
// percent-decoding splits and errors, name=value edges,
// email edges, hex/UUID boundaries, and RedactURL
// shapes. These helpers are the shared folding rule
// every module's template renderer depends on.

func TestCarriesJWTInvalidShapes(t *testing.T) {
	// eyJ present but the tail is not a three-part JWT.
	for _, segment := range []string{
		"prefix-eyJhbGciOiJIUzI1NiJ9.txt",
		"prefix-eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0",
		"prefix-eyJ!!!.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"no-jwt-here-at-all",
	} {
		if IsTokenPathSegment(segment) {
			t.Errorf("IsTokenPathSegment(%q) = true, want false", segment)
		}
	}
	// A bare eyJ fragment glued to a short prefix is
	// still token-shaped by the base64url rule (26 chars,
	// three classes) — redacting it is the safe side.
	if !IsTokenPathSegment("prefix-eyJhbGciOiJIUzI1NiJ9") {
		t.Errorf("eyJ fragment not recognised as token-shaped")
	}
	// A JWT glued to a prefix with trailing junk after
	// the signature still carries a JWT.
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	if !IsTokenPathSegment("auth-" + jwt) {
		t.Errorf("glued JWT not recognised")
	}
	// Three dot parts but one too short to be base64url.
	if IsTokenPathSegment("eyJ.a.b") {
		t.Errorf("short JWT parts recognised")
	}
	// Three long mixed parts without the eyJ prefix still
	// count when the whole segment is long enough.
	if !IsTokenPathSegment("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789") {
		t.Errorf("long mixed three-part segment not recognised")
	}
}

func TestPercentDecodingEdges(t *testing.T) {
	// Decoded text carries a slash: parts are judged
	// separately; a token part still folds the segment.
	if !IsTokenPathSegment("Ab3dEf6hIjKlMnOpQrStUvWx%2Fusers") {
		t.Errorf("decoded token part missed")
	}
	if IsTokenPathSegment("users%2Fdocuments") {
		t.Errorf("decoded plain words folded")
	}
	// Invalid percent encoding: judged raw, not decoded.
	if IsTokenPathSegment("%zz%zz%zz%zz%zz%zz%zz%zz") {
		t.Errorf("invalid percent encoding folded")
	}
	// Decoded equals raw: no recursion, judged as-is.
	if IsTokenPathSegment("plain-segment") {
		t.Errorf("plain segment folded")
	}
}

func TestNameValueEdges(t *testing.T) {
	// Value too short to be a token.
	if IsTokenPathSegment("token=abc123") {
		t.Errorf("short name=value folded")
	}
	// Trailing padding is trimmed before judging.
	if !IsTokenPathSegment("session=Ab3dEf6hIjKlMnOpQrStUvWxYz01==") {
		t.Errorf("padded name=value missed")
	}
	// No value half at all.
	if IsTokenPathSegment("token=") {
		t.Errorf("empty name=value folded")
	}
	// "=" at position 0 is not a name=value shape.
	if IsTokenPathSegment("=Ab3dEf6hIjKlMnOpQrStUvWxYz01") {
		t.Errorf("leading-= value folded")
	}
}

func TestEmailEdges(t *testing.T) {
	for _, segment := range []string{
		"@example.com",
		"user@",
		"user@exa mple.com",
		"user@example",
	} {
		if IsTokenPathSegment(segment) {
			t.Errorf("IsTokenPathSegment(%q) = true, want false", segment)
		}
	}
	if !IsTokenPathSegment("first.last+tag@example.co.uk") {
		t.Errorf("valid email missed")
	}
}

func TestHexAndUUIDBoundaries(t *testing.T) {
	// 24-hex ObjectId is an ID, not a token.
	if IsTokenPathSegment("507f1f77bcf86cd799439011") {
		t.Errorf("ObjectId folded as token")
	}
	// 32-hex with no letter is all digits: not a token.
	if IsTokenPathSegment("12345678901234567890123456789012") {
		t.Errorf("all-digit hex folded as token")
	}
	// 31-hex with a letter: below the token length.
	if IsTokenPathSegment("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5") {
		t.Errorf("31-hex folded as token")
	}
	// A valid UUID is an ID.
	if IsTokenPathSegment("550e8400-e29b-41d4-a716-446655440000") {
		t.Errorf("UUID folded as token")
	}
	// A UUID-shaped string with a bad character falls
	// through to the base64 rule (dashes split it into
	// short words, so it stays structure).
	if IsTokenPathSegment("550e8400-e29b-41d4-a716-44665544000g") {
		t.Errorf("bad UUID folded as token")
	}
	// Plain numbers are IDs.
	if IsTokenPathSegment("123456789") {
		t.Errorf("numeric segment folded as token")
	}
}

func TestBase64URLTokenEdges(t *testing.T) {
	// Single character class at 24+ is not a token.
	if IsTokenPathSegment("aaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Errorf("single-class segment folded")
	}
	// Three slug words with one token-length part: the
	// token part wins over the slug guard.
	if !IsTokenPathSegment("reset-confirmation-Ab3dEf6hIjKlMnOpQrStUvWxYz01") {
		t.Errorf("slug with token part missed")
	}
	// Upper+lower, no digit, low entropy: a camelCase
	// route word, not a token.
	if IsTokenPathSegment("PasswordResetConfirmationPage") {
		t.Errorf("camelCase route word folded")
	}
	// Upper+lower+digit at exactly 24: a token.
	if !IsTokenPathSegment("Ab3dEf6hIjKlMnOpQrStUvWx") {
		t.Errorf("24-char mixed token missed")
	}
}

func TestRedactURLShapes(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"://bad", "/"},
		{"https://EXAMPLE.TEST", "https://example.test/"},
		{"https://user:secret@example.test/api/users/123?token=abc#frag", "https://example.test/api/users/123"},
		{"http://h.test/api/Ab3dEf6hIjKlMnOpQrStUvWx", "http://h.test/api/{redacted}"},
		{"/api/users/123", "/api/users/123"},
		{"", "/"},
	}
	for _, tc := range cases {
		if got := RedactURL(tc.in); got != tc.want {
			t.Errorf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestHeaderValueCaseEdges(t *testing.T) {
	headers := []HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "application/json"},
		{Name: "X-Empty", Present: true, Value: ""},
		{Name: "X-Absent", Present: false, Value: "yes"},
	}
	if v, ok := HeaderValue(headers, "content-type"); !ok || v != "application/json" {
		t.Fatalf("case-insensitive lookup failed: %q %v", v, ok)
	}
	if _, ok := HeaderValue(headers, "content-typ"); ok {
		t.Fatalf("short name matched")
	}
	if _, ok := HeaderValue(headers, "x-empty"); ok {
		t.Fatalf("empty value reported present")
	}
	if _, ok := HeaderValue(headers, "x-absent"); ok {
		t.Fatalf("absent header reported present")
	}
	if HasHeader(headers, "CONTENT-TYPE") != true {
		t.Fatalf("HasHeader case fold failed")
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were the percent-decoded
// fall-through in IsTokenPathSegment, RedactURL's
// scheme-less host form, and the empty/invalid
// inputs of the small shape helpers.
func TestPercentDecodedFallThrough(t *testing.T) {
	// "%68%65%6C%6C%6F" decodes to "hello": not
	// token-shaped, no separator — the decoded form
	// is judged whole and still not a token.
	if IsTokenPathSegment("%68%65%6C%6C%6F") {
		t.Fatalf("percent-encoded 'hello' must not be token-shaped")
	}
	// Percent-encoded 32-hex token: decodes to a
	// token-shaped value, recognised via recursion.
	if !IsTokenPathSegment("%61%62%63%64%65%661234567890abcdef1234567890") {
		t.Fatalf("percent-encoded hex token must be token-shaped")
	}
}

func TestRedactURLSchemeLessHost(t *testing.T) {
	if got := RedactURL("//api.example.test/v1/x?token=abc"); got != "api.example.test/v1/x" {
		t.Fatalf("scheme-less = %q", got)
	}
	if got := RedactURL("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q", got)
	}
}

func TestShapeHelperEdges(t *testing.T) {
	if isNumeric("") || isHex("") || isBase64URLChars("") {
		t.Fatalf("empty input must be false for the shape helpers")
	}
	if hasHexLetter("123456") {
		t.Fatalf("digit-only string has no hex letter")
	}
	if !hasHexLetter("123a") {
		t.Fatalf("hex letter must be seen")
	}
	if hasLower("ABC123") {
		t.Fatalf("upper+digit string has no lowercase")
	}
	if isUUID("550e8400e29b-41d4-a716-446655440000") {
		t.Fatalf("wrong char at a dash position must not be a UUID")
	}
	if isSlugWord("ab!") {
		t.Fatalf("non-alphanumeric part must not be a slug word")
	}
	if !isSlugWord("v2") || !isSlugWord("2026") {
		t.Fatalf("version/year parts are slug words")
	}
}
