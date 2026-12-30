package recorder

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 lane N: the per-request header guard refused a
// finite list of auth-shaped names, so other well-known
// credential carriers (Google/AWS key headers, a bare
// X-Session, forwarded/original Authorization, a digit-
// suffixed Authorization) rode under this identity's label —
// the manufactured cross-identity proof the guard exists to
// prevent.
func TestLaneN20261230PerRequestCredentialCarriersDropped(t *testing.T) {
	carriers := []string{
		"X-Goog-Api-Key", "X-Amz-Security-Token", "X-ApiKey",
		"X-Session", "X-Forwarded-Authorization",
		"X-Original-Authorization", "X-Auth-Key",
		"X-Client-Secret", "X-Signature", "Authorization2",
	}
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range carriers {
			got[name] = r.Header.Get(name)
		}
		got["X-Extra"] = r.Header.Get("X-Extra")
		got["X-Request-Id"] = r.Header.Get("X-Request-Id")
		got["X-Api-Version"] = r.Header.Get("X-Api-Version")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	headers := map[string]string{
		"X-Extra": "1", "X-Request-Id": "req-1",
		"X-Api-Version": "2",
	}
	for _, name := range carriers {
		headers[name] = "other-identity-material"
	}
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	if _, err := rec.Request("GET", srv.URL+"/x", headers, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range carriers {
		if got[name] != "" {
			t.Errorf("per-request credential carrier %s reached server: %q", name, got[name])
		}
	}
	// Positive controls: benign per-request headers still merge.
	for name, want := range map[string]string{
		"X-Extra": "1", "X-Request-Id": "req-1", "X-Api-Version": "2",
	} {
		if got[name] != want {
			t.Errorf("benign per-request header %s dropped: %q", name, got[name])
		}
	}
}
