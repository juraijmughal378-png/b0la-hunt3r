package profilediff

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Review 2026-12-28 third pass: a duplicated Content-Type
// header recorded as one comma-joined value
// ("application/json, application/json" — how recorders
// and proxies join duplicate headers) was not recognised
// at all: profile selection fell back to ProfileAuto, the
// reported type was redacted as bogus, and
// CompareResponses invented a Content-Type change
// against the same type recorded singly.
func TestReview20261228cJoinedDuplicateContentType(t *testing.T) {
	headers := map[string]string{
		"Content-Type": "application/json, application/json",
	}
	if ct, ok := ContentType(headers); !ok || ct != "application/json" {
		t.Errorf("ContentType(joined duplicate) = %q, %v, want application/json, true", ct, ok)
	}
	if got := ProfileForHeaders(headers); got != differ.ProfileJSON {
		t.Errorf("ProfileForHeaders(joined duplicate) = %q, want json", got)
	}
	headers = map[string]string{
		"Content-Type": "text/html; charset=utf-8, text/html; charset=utf-8",
	}
	if ct, ok := ContentType(headers); !ok || ct != "text/html; charset=utf-8" {
		t.Errorf("ContentType(joined html) = %q, %v, want text/html; charset=utf-8, true", ct, ok)
	}
	// Joined vs single recording of the same type is not
	// a Content-Type change.
	joined := map[string]string{"Content-Type": "application/json, application/json"}
	single := map[string]string{"Content-Type": "application/json"}
	body := `{"id":1,"name":"alice"}`
	if r := CompareResponses(joined, single, body, body); !r.Equal ||
		r.Profile != differ.ProfileJSON || r.DifferenceCount != 0 {
		t.Errorf("joined vs single = %+v, want equal under json with no differences", r)
	}
	// Positive controls: a quoted comma inside a
	// parameter is one header, not a join; a bogus first
	// value does not let a later joined value guess a
	// masking profile; a single type is untouched.
	headers = map[string]string{
		"Content-Type": `multipart/form-data; boundary="a,b"`,
	}
	if ct, ok := ContentType(headers); !ok || ct != `multipart/form-data; boundary="a,b"` {
		t.Errorf("ContentType(quoted comma) = %q, %v, want value unchanged", ct, ok)
	}
	headers = map[string]string{
		"Content-Type": "not-a-type, application/json",
	}
	if got := ProfileForHeaders(headers); got != differ.ProfileAuto {
		t.Errorf("ProfileForHeaders(bogus first) = %q, want auto", got)
	}
	headers = map[string]string{"Content-Type": "application/json; charset=utf-8"}
	if ct, ok := ContentType(headers); !ok || ct != "application/json; charset=utf-8" {
		t.Errorf("ContentType(single) = %q, %v, want unchanged", ct, ok)
	}
}
