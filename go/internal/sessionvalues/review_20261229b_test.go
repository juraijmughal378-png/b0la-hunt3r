package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 second pass, vocabulary: the JSF view
// state field (javax.faces.ViewState), Drupal's
// form_build_id and Struts' struts.token are session-bound
// form values like __VIEWSTATE/form_token, but none was a
// session field, so they were neither learned nor
// substituted and the stale value rode into the replay.
func TestReview29bFrameworkSessionFields(t *testing.T) {
	fresh := strings.Join([]string{"fresh", "field", "29"}, "-")
	stale := strings.Join([]string{"stale", "field", "29"}, "-")
	for _, name := range []string{
		"javax.faces.ViewState", "form_build_id", "struts.token",
	} {
		if !IsSessionField(name) {
			t.Errorf("IsSessionField(%q) = false", name)
		}
		store := NewSessionValueStore()
		store.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
			ResponseBody: `<input type="hidden" name="` + name +
				`" value="` + fresh + `">`})
		out := store.Substitute(models.Exchange{Method: "POST",
			URL: "http://lab/submit", RequestBody: name + "=" + stale})
		if strings.Contains(out.RequestBody, stale) ||
			!strings.Contains(out.RequestBody, fresh) {
			t.Errorf("%s not learned/substituted: %s", name, out.RequestBody)
		}
	}
	// Positive controls: a bare token and Drupal's public
	// form_id stay unlearned, csrf_token still works.
	for _, name := range []string{"token", "form_id", "state"} {
		if IsSessionField(name) {
			t.Errorf("IsSessionField(%q) = true, want false", name)
		}
	}
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `{"csrf_token":"` + fresh + `"}`})
	out := store.Substitute(models.Exchange{Method: "POST",
		URL: "http://lab/submit", RequestBody: "csrf_token=" + stale})
	if out.RequestBody != "csrf_token="+fresh {
		t.Errorf("csrf positive control: %s", out.RequestBody)
	}
}
