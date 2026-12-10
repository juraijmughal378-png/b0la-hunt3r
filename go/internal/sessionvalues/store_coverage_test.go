package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestStoreHasAndNestedSubstitute(t *testing.T) {
	store := NewSessionValueStore()
	store.Learn([]models.Exchange{getExchange(`{"csrf_token":"fresh-value"}`)})
	if !store.Has("CSRF-Token") || store.Has("nonce") {
		t.Fatal("Has mismatch")
	}
	if store.ValueOf("missing") != "" {
		t.Fatal("missing ValueOf must be empty")
	}
	ex := models.Exchange{
		IdentityLabel: "alice", Method: "POST", URL: "http://lab/submit",
		RequestBody: `{"items":[{"csrf_token":"stale"}],"other":1}`,
	}
	out := store.Substitute(ex)
	if !strings.Contains(out.RequestBody, "fresh-value") || strings.Contains(out.RequestBody, "stale") {
		t.Fatalf("nested substitute failed: %s", out.RequestBody)
	}
	if ex.RequestBody == out.RequestBody {
		t.Fatal("input must not be mutated / output must differ")
	}
}
