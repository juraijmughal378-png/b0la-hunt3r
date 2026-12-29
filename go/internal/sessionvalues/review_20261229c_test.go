package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass, vocabulary: the vBulletin securitytoken and
// Discuz formhash hidden fields are session-bound form values
// like form_token, but were neither learned nor substituted.
func TestReview29cForumSessionFields(t *testing.T) {
	fresh := strings.Join([]string{"fresh", "field", "29"}, "-")
	stale := strings.Join([]string{"stale", "field", "29"}, "-")
	for _, name := range []string{"securitytoken", "formhash"} {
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
	// Controls: bare token/form_id stay unlearned.
	for _, name := range []string{"token", "form_id", "hash"} {
		if IsSessionField(name) {
			t.Errorf("IsSessionField(%q) = true, want false", name)
		}
	}
}
