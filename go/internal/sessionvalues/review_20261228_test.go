package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: Laravel's CSRF field is `_token` —
// normalisation stripped the underscore, leaving the bare
// `token` that deliberately never matches, so the field
// was neither learned nor substituted and every replay
// carried the stale value.
func TestReviewLaravelUnderscoreToken(t *testing.T) {
	if !IsSessionField("_token") {
		t.Fatal("_token not recognised as a session field")
	}
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `<input type="hidden" name="_token" value="fresh-value">`})
	if got := store.ValueOf("_token"); got != "fresh-value" {
		t.Fatalf("ValueOf(_token) = %q, want fresh-value", got)
	}
	out := store.Substitute(models.Exchange{Method: "POST",
		URL:         "http://lab/submit",
		RequestBody: "_token=stale-value&name=alice"})
	if !strings.Contains(out.RequestBody, "_token=fresh-value") {
		t.Errorf("_token not substituted: %s", out.RequestBody)
	}
	// Positive controls: a bare token is still identity
	// material — never matched, never overwritten by the
	// _token value.
	if IsSessionField("token") {
		t.Error("bare token matched as session field")
	}
	out = store.Substitute(models.Exchange{Method: "POST",
		URL:         "http://lab/submit",
		RequestBody: "token=identity-material"})
	if !strings.Contains(out.RequestBody, "token=identity-material") {
		t.Errorf("bare token overwritten: %s", out.RequestBody)
	}
}
