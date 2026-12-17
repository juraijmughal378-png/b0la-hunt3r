package models

import (
	"strings"
	"testing"
	"time"
)

// Hardening wave 63 (2026-12-17). Adversarial spellings of
// token/ID values must not survive redaction, and CSP/header
// shape checks must not be evaded or erased by padding,
// lookalikes or an unrestricted companion policy.

func TestWave63EncodedLookalikeTokensFold(t *testing.T) {
	for _, segment := range []string{
		// HTML-entity spelling of the leading 'A', and a
		// fully entity-encoded token.
		"&#65;b3dEf6hIjKlMnOpQrStUvWx",
		"&#x41;b3dEf6hIjKlMnOpQrStUvWx",
		// Fullwidth spelling of the same token shape.
		"Ａｂ３ｄＥｆ６ｈＩｊＫｌＭｎＯｐＱｒＳｔＵｖＷｘ",
		// Zero-width / BOM / bidi marks spliced into a token.
		"Ab3d\u200bEf6h\ufeffIjKlMnOpQrStUvWx",
		"Ab3d\u202eEf6hIjKlMnOpQrStUvWx",
		// Entity-encoded '@' in an email identifier.
		"alice&#64;example.test",
	} {
		if got := FoldPathSegment(segment); got != "{redacted}" {
			t.Errorf("FoldPathSegment(%q) = %q, want {redacted}", segment, got)
		}
		if strings.Contains(FoldPathSegment(segment), "b3dEf6h") {
			t.Errorf("FoldPathSegment(%q) leaked token body", segment)
		}
	}
	// Lookalike route words are not tokens and stay verbatim.
	for _, segment := range []string{"ｄｏｃｕｍｅｎｔｓ", "fish&amp;chips", "password-reset-confirmation"} {
		if got := FoldPathSegment(segment); got != segment {
			t.Errorf("FoldPathSegment(%q) = %q, want unchanged", segment, got)
		}
	}
}

func TestWave63PunctuationGluedIDsAndTokensFold(t *testing.T) {
	redacted := []string{
		"token:Ab3dEf6hIjKlMnOpQrStUvWx",
		"a,Ab3dEf6hIjKlMnOpQrStUvWx",
		"auth|eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
	}
	for _, segment := range redacted {
		if got := FoldPathSegment(segment); got != "{redacted}" {
			t.Errorf("FoldPathSegment(%q) = %q, want {redacted}", segment, got)
		}
	}
	ids := []string{
		// Matrix parameter carrying a short session id.
		"users;jsessionid=Ab3dEf6hIjKl",
		// Braced / URN-wrapped UUIDs a caller's bare-UUID
		// rule would miss.
		"{550e8400-e29b-41d4-a716-446655440000}",
		"urn:uuid:550e8400-e29b-41d4-a716-446655440000",
		"user:12345678",
		"@alice123",
		// Dotted token: three mixed-case parts.
		"Ab3dEf6h.IjKlMnOp.QrStUvWx",
		// Phone-number-shaped segment.
		"+15551234567",
	}
	for _, segment := range ids {
		if got := FoldPathSegment(segment); got != "{id}" {
			t.Errorf("FoldPathSegment(%q) = %q, want {id}", segment, got)
		}
	}
	for _, segment := range []string{
		"appsettings.Production.json",
		"grpc.reflection.v1.ServerReflection",
		"java.lang.NullPointerException",
		"page:2",
		"@angular",
		"documents",
	} {
		if got := FoldPathSegment(segment); got != segment {
			t.Errorf("FoldPathSegment(%q) = %q, want unchanged", segment, got)
		}
	}
	if got := RedactPath("/api/users;jsessionid=Ab3dEf6hIjKl/profile"); strings.Contains(got, "Ab3dEf6h") {
		t.Errorf("RedactPath leaked matrix session id: %q", got)
	}
}

func TestWave63CSPScriptElemAndStyleMerge(t *testing.T) {
	// script-src-elem granting 'unsafe-inline' is inline
	// script execution even when script-src itself is strict.
	shape := ParseCSPShape("script-src 'self'; script-src-elem 'unsafe-inline'")
	if !shape.ScriptUnsafeInline {
		t.Fatalf("script-src-elem unsafe-inline missed: %+v", shape)
	}
	// Merging with a style-unrestricted policy must not
	// erase the other policy's style 'unsafe-inline'
	// (the script permit rule, applied to style).
	merged := MergeCSPShapes(ParseCSPShape("style-src 'unsafe-inline'"),
		ParseCSPShape("img-src 'self'"))
	if !merged.StyleUnsafeInline {
		t.Fatalf("merge with style-unrestricted policy erased shape: %+v", merged)
	}
	// A strict style policy still intersects it away.
	merged = MergeCSPShapes(ParseCSPShape("style-src 'unsafe-inline'"),
		ParseCSPShape("style-src 'self'"))
	if merged.StyleUnsafeInline {
		t.Fatalf("strict style policy did not intersect: %+v", merged)
	}
	// Legacy/foreign shape with the flag but no set-marker
	// (pre-wave-63 export) merged with an unrestricted
	// policy keeps the flag.
	merged = MergeCSPShapes(CSPShape{StyleUnsafeInline: true}, CSPShape{})
	if !merged.StyleUnsafeInline {
		t.Fatalf("legacy style shape erased by empty merge: %+v", merged)
	}
}

func TestWave63HeaderSensitiveValueAndPadding(t *testing.T) {
	// A foreign/hand-edited record that smuggles a value
	// onto a sensitive header must not hand it back: the
	// allowlist contract is enforced at read time too.
	headers := []HeaderRecord{
		{Name: "Authorization", Present: true, Value: "fixture-secret"},
		{Name: "x-api-key", Present: true, Value: "fixture-secret"},
		{Name: "x-session-token", Present: true, Value: "fixture-secret"},
		{Name: "set-cookie", Present: true, Value: "fixture-secret"},
		{Name: "access-control-allow-credentials", Present: true, Value: "true"},
		{Name: "\vcontent-type\f", Present: true, Value: "application/json"},
	}
	for _, name := range []string{"authorization", "X-Api-Key", "x-session-token", "set-cookie"} {
		if v, ok := HeaderValue(headers, name); ok || v != "" {
			t.Errorf("HeaderValue(%q) = %q,%v, want redacted", name, v, ok)
		}
		if vs := HeaderValues(headers, name); len(vs) != 0 {
			t.Errorf("HeaderValues(%q) = %v, want none", name, vs)
		}
		if !HasHeader(headers, name) {
			t.Errorf("HasHeader(%q) = false, presence is still known", name)
		}
	}
	if v, ok := HeaderValue(headers, "access-control-allow-credentials"); !ok || v != "true" {
		t.Errorf("allow-credentials value = %q,%v, want true,true", v, ok)
	}
	// Vertical-tab/form-feed padding is transport noise.
	if v, ok := HeaderValue(headers, "\fContent-Type\v"); !ok || v != "application/json" {
		t.Errorf("VT/FF padded lookup = %q,%v", v, ok)
	}
	// A zero-width lookalike is not the real header: it
	// must not satisfy a presence check.
	zw := []HeaderRecord{{Name: "content-type\u200b", Present: true, Value: "application/json"}}
	if HasHeader(zw, "content-type") {
		t.Errorf("zero-width header lookalike matched content-type")
	}
	// Role lookalikes/padding never invent privilege.
	for _, role := range []string{" admin", "Admin", "ADMIN", "ａｄｍｉｎ", "admin\u200b"} {
		if ValidRole(role) || (Identity{Role: role}).EffectiveRole() != RoleUser {
			t.Errorf("role %q must be invalid and default to user", role)
		}
	}
}

func TestWave63IdentityStringUnicodeControls(t *testing.T) {
	id := Identity{
		Label:       "alice\u202eadmin\u200b\u0085\u2028bob",
		Role:        RoleAdmin,
		AuthHeaders: map[string]string{"Authorization": "fixture-secret"},
		Cookies:     map[string]string{"session": "fixture-secret"},
	}
	s := id.String()
	if strings.ContainsAny(s, "\u202e\u200b\u0085\u2028") || strings.Contains(s, "fixture-secret") {
		t.Fatalf("identity String leaked controls/auth: %q", s)
	}
	if got := (Identity{Label: "café"}).String(); !strings.Contains(got, "café") {
		t.Fatalf("ordinary unicode label mangled: %q", got)
	}
}

func TestWave63RedactURLHostTokenAndDeepEncoding(t *testing.T) {
	if got := RedactURL("https://Ab3dEf6hIjKlMnOpQrStUvWx.example.test/api/users"); got != "https://{redacted}.example.test/api/users" {
		t.Errorf("token subdomain not folded: %q", got)
	}
	if got := RedactURL("https://api.example.test/api/users?token=fixture-secret"); got != "https://api.example.test/api/users" {
		t.Errorf("ordinary host changed: %q", got)
	}
	// Deeply nested percent-encoding must fold in linear
	// time, not recurse quadratically (or overflow).
	deep := "%" + strings.Repeat("25", 100000) + "41b3dEf6hIjKlMnOpQrStUvWx"
	start := time.Now()
	if got := FoldPathSegment(deep); got != "{redacted}" {
		t.Fatalf("deeply encoded segment = %.40q, want {redacted}", got)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("deep encoding fold took %v", elapsed)
	}
	// Huge inputs stay linear and deterministic.
	huge := strings.Repeat("Ab3dEf6h", 20000)
	if FoldPathSegment(huge) != "{redacted}" || FoldPathSegment(huge) != FoldPathSegment(huge) {
		t.Fatalf("huge token segment not deterministically redacted")
	}
	if shape := ParseCSPShape(strings.Repeat("script-src 'self'; ", 20000)); shape.ScriptUnsafeInline {
		t.Fatalf("huge CSP shape wrong: %+v", shape)
	}
}
