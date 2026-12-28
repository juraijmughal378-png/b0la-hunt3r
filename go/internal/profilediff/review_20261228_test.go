package profilediff

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Wave T lane A (2026-12-28): a blank "Content-Type" entry
// shadowed a real value recorded under another spelling of
// the header name. Blank means "no value" everywhere else in
// ContentType, so the recorded application/json must still
// be found instead of silently falling back to ProfileAuto.
func TestReview20261228BlankContentTypeDoesNotShadowValue(t *testing.T) {
	headers := map[string]string{
		"Content-Type": "  ",
		"content-type": "application/json",
	}
	if ct, ok := ContentType(headers); !ok || ct != "application/json" {
		t.Errorf("ContentType(blank exact + value) = %q, %v, want application/json, true", ct, ok)
	}
	if got := ProfileForHeaders(headers); got != differ.ProfileJSON {
		t.Errorf("ProfileForHeaders(blank exact + value) = %q, want json", got)
	}
	// Same shadowing without the exact spelling: the
	// lexicographically first spelling is blank, a later
	// spelling carries the value.
	headers = map[string]string{
		"CONTENT-TYPE": "",
		"content-type": "text/html",
	}
	if ct, ok := ContentType(headers); !ok || ct != "text/html" {
		t.Errorf("ContentType(blank first + value) = %q, %v, want text/html, true", ct, ok)
	}
	// Positive controls: a non-blank exact spelling still
	// wins over other spellings, and all-blank still
	// reports no content type.
	headers = map[string]string{
		"Content-Type": "application/json",
		"content-type": "text/html",
	}
	if ct, ok := ContentType(headers); !ok || ct != "application/json" {
		t.Errorf("ContentType(exact wins) = %q, %v, want application/json, true", ct, ok)
	}
	if _, ok := ContentType(map[string]string{
		"Content-Type": " ", "content-type": "",
	}); ok {
		t.Error("all-blank spellings must report no content type")
	}
}
