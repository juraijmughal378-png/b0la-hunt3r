package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane S3: a double-percent-encoded
// session field name (%2563srf_token) decoded only once
// in substitutePairs, so it never matched the store and
// the stale value rode into the replay — the same
// twice-decoding-server shape safetypolicy adopted on
// 2026-12-28. Unrelated double-encoded names must keep
// their recorded spelling, not be decoded into a
// different field.
func TestReview20261229DoubleEncodedFieldNameSubstituted(t *testing.T) {
	fresh := strings.Join([]string{"fresh", "value", "29"}, "-")
	stale := strings.Join([]string{"stale", "value", "29"}, "-")
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `{"csrf_token":"` + fresh + `"}`})

	out := store.Substitute(models.Exchange{Method: "POST",
		URL:         "http://lab/submit?%2563srf_token=" + stale,
		RequestBody: "%2563srf_token=" + stale + "&%2576iew=full"})
	if strings.Contains(out.URL, stale) || !strings.Contains(out.URL, fresh) {
		t.Errorf("double-encoded query field not substituted: %s", out.URL)
	}
	if strings.Contains(out.RequestBody, stale) ||
		!strings.Contains(out.RequestBody, fresh) {
		t.Errorf("double-encoded form field not substituted: %s", out.RequestBody)
	}
	if !strings.Contains(out.RequestBody, "%2576iew=full") {
		t.Errorf("unrelated double-encoded field mangled: %s", out.RequestBody)
	}
	// Positive control: the plain spelling still works.
	out = store.Substitute(models.Exchange{Method: "POST",
		URL: "http://lab/submit", RequestBody: "csrf_token=" + stale})
	if out.RequestBody != "csrf_token="+fresh {
		t.Errorf("plain form field no longer substituted: %s", out.RequestBody)
	}
}

// Review 2026-12-29 lane S3: a session value wrapped in
// a JSON array ({"csrf_token":["..."]}) was neither
// learned nor substituted — extraction rejected the
// non-scalar and refresh recursed past the scalar
// elements — so the replay carried the stale value and
// failed for a reason unrelated to authorisation.
// safetypolicy's body scan already reads this shape.
func TestReview20261229ArrayWrappedJSONValue(t *testing.T) {
	fresh := strings.Join([]string{"fresh", "array", "29"}, "-")
	stale := strings.Join([]string{"stale", "array", "29"}, "-")
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `{"csrf_token":["` + fresh + `"]}`})
	if got := store.ValueOf("csrf_token"); got != fresh {
		t.Fatalf("array-wrapped value not learned: %q", got)
	}
	out := store.Substitute(models.Exchange{Method: "POST",
		URL:         "http://lab/submit",
		RequestBody: `{"csrf_token":["` + stale + `"],"note":"keep"}`})
	if strings.Contains(out.RequestBody, stale) ||
		!strings.Contains(out.RequestBody, fresh) ||
		!strings.Contains(out.RequestBody, "keep") {
		t.Errorf("array-wrapped stale value survived: %s", out.RequestBody)
	}
	// Positive controls: the scalar spelling still learns
	// and substitutes, and an object-wrapped value is
	// still not a session value.
	plain := NewSessionValueStore()
	plain.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `{"csrf_token":"` + fresh + `"}`})
	out = plain.Substitute(models.Exchange{Method: "POST",
		URL: "http://lab/submit", RequestBody: `{"csrf_token":"` + stale + `"}`})
	if !strings.Contains(out.RequestBody, fresh) {
		t.Errorf("scalar positive control failed: %s", out.RequestBody)
	}
	object := NewSessionValueStore()
	object.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `{"csrf_token":{"nested":"` + fresh + `"}}`})
	if got := object.ValueOf("csrf_token"); got != "" {
		t.Errorf("object-wrapped value learned: %q", got)
	}
}
