package models

import (
	"strings"
	"testing"
)

// Review 2026-12-28 second pass (wave AJ): camelCase
// credential header names with no separator leaked via
// HeaderValue — parts stayed glued ("secrettoken") and
// the joined-marker list never contained plain "token".
func TestReview20261228cCamelCaseSensitiveHeaders(t *testing.T) {
	for _, name := range []string{
		"secretToken", "idToken", "csrfToken",
		"sessionCookie", "apiSecret", "authCookie",
	} {
		headers := []HeaderRecord{{Name: name, Present: true, Value: "hunter2xyz-value"}}
		if v, ok := HeaderValue(headers, name); ok || v != "" {
			t.Errorf("HeaderValue(%q) leaked %q", name, v)
		}
		if vs := HeaderValues(headers, name); len(vs) != 0 {
			t.Errorf("HeaderValues(%q) leaked %v", name, vs)
		}
	}
	// Positive controls: ordinary allowlisted values and
	// the boolean credentials header stay readable.
	headers := []HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
		{Name: "access-control-allow-credentials", Present: true, Value: "true"},
		{Name: "cache-control", Present: true, Value: "no-store"},
	}
	if v, ok := HeaderValue(headers, "content-type"); !ok || v != "application/json" {
		t.Errorf("content-type refused: %q %v", v, ok)
	}
	if v, ok := HeaderValue(headers, "access-control-allow-credentials"); !ok || v != "true" {
		t.Errorf("allow-credentials refused: %q %v", v, ok)
	}
}

// Invisible fillers/combining grapheme joiner in a label
// rendered verbatim (scope refuses the same runes).
func TestReview20261228cLabelInvisibleRunesFolded(t *testing.T) {
	for _, r := range []rune{'\u3164', '\u034f', '\ufffc', '\u115f'} {
		out := Identity{Label: "alice" + string(r) + "bob"}.String()
		if strings.ContainsRune(out, r) {
			t.Errorf("label rune %U rendered verbatim: %q", r, out)
		}
	}
	if out := (Identity{Label: "alice"}).String(); !strings.Contains(out, "alice") {
		t.Errorf("ordinary label masked: %q", out)
	}
}
