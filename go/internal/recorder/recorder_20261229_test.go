package recorder

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane B: per-request headers could not override the
// identity's auth or routing, but the routing denylist named
// only three method-override spellings — X-HTTP-Method,
// X-Original-HTTP-Method, Method-Override and friends rode a
// recorded GET and could turn it into a write under this
// identity's label.
func TestLaneB20261229PerRequestOverrideHeadersDropped(t *testing.T) {
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range []string{
			"X-Http-Method", "X-Original-Http-Method", "Method-Override",
			"Http-Method-Override", "X-Override-Method", "Override-Method",
			"X-Method", "X-Extra",
		} {
			got[name] = r.Header.Get(name)
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	if _, err := rec.Request("GET", srv.URL+"/x", map[string]string{
		"X-HTTP-Method":          "DELETE",
		"X-Original-HTTP-Method": "DELETE",
		"Method-Override":        "DELETE",
		"HTTP-Method-Override":   "DELETE",
		"X-Override-Method":      "DELETE",
		"Override-Method":        "DELETE",
		"X-Method":               "DELETE",
		"X-Extra":                "1",
	}, ""); err != nil {
		t.Fatal(err)
	}
	for name, value := range got {
		if name == "X-Extra" {
			continue
		}
		if value != "" {
			t.Errorf("per-request override header %s reached server: %q", name, value)
		}
	}
	if got["X-Extra"] != "1" {
		t.Errorf("benign per-request header dropped: %q", got["X-Extra"])
	}
}
