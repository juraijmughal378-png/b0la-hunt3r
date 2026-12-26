package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: math-bold/circled/small-cap/combining
// spellings of a csrf field name are the same session
// field, for learning and substitution alike.
func TestReviewDisguisedSessionFieldNames(t *testing.T) {
	for _, name := range []string{
		"𝐜srf_token", "ⓒsrf_token", "ᴄsrf_token", "c\u0301srf_token",
	} {
		if !IsSessionField(name) {
			t.Errorf("disguised session field %q not recognised", name)
		}
	}
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `{"csrf_token":"fresh-value"}`})
	out := store.Substitute(models.Exchange{Method: "POST",
		URL:         "http://lab/submit",
		RequestBody: `{"𝐜srf_token":"stale-value"}`})
	if !strings.Contains(out.RequestBody, "fresh-value") {
		t.Errorf("disguised field not substituted: %s", out.RequestBody)
	}
	// Positive control: bare token still never matches.
	if IsSessionField("token") {
		t.Error("bare token matched as session field")
	}
}

// Review 2026-12-26: a secret-shaped field name, host
// label or dotless-email segment must not print verbatim
// in stored names or source endpoints.
func TestReviewSecretShapedNamesAndEndpoints(t *testing.T) {
	secret := "whsec_" + strings.Repeat("0", 16)
	store := NewSessionValueStore()
	learned := store.Observe(models.Exchange{Method: "GET",
		URL:          "http://" + secret + ".lab/users/alice@localhost/form",
		ResponseBody: `{"csrf_` + secret + `":"value-1"}`})
	if len(learned) != 1 {
		t.Fatalf("learned = %+v", learned)
	}
	if strings.Contains(learned[0].Name, secret) {
		t.Errorf("stored field name leaks secret: %q", learned[0].Name)
	}
	if strings.Contains(learned[0].SourceEndpoint, secret) ||
		strings.Contains(learned[0].SourceEndpoint, "alice@localhost") {
		t.Errorf("source endpoint leaks: %q", learned[0].SourceEndpoint)
	}
	// Positive control: ordinary name/endpoint stay readable.
	learned = store.Observe(models.Exchange{Method: "GET",
		URL:          "http://lab/form",
		ResponseBody: `{"csrf_token":"value-2"}`})
	if len(learned) != 1 || learned[0].Name != "csrf_token" ||
		!strings.Contains(learned[0].SourceEndpoint, "lab/form") {
		t.Errorf("ordinary field mangled: %+v", learned)
	}
}

// Review 2026-12-26: a session field riding as a matrix
// parameter in the URL path is refreshed like a query one.
func TestReviewMatrixParamSubstitution(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `{"csrf_token":"fresh-value"}`})
	out := store.Substitute(models.Exchange{Method: "POST",
		URL: "http://lab/submit;csrf_token=stale-value;v=2"})
	if !strings.Contains(out.URL, "csrf_token=fresh-value") ||
		strings.Contains(out.URL, "stale-value") {
		t.Errorf("matrix session field not substituted: %s", out.URL)
	}
	if !strings.Contains(out.URL, "v=2") {
		t.Errorf("unrelated matrix parameter lost: %s", out.URL)
	}
}
