package stateverify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Lane V second pass (2026-12-29), runtime fake: the
// owner view declares the basket public under the first
// duplicate visibility spelling and private under the
// second. No DELETE may be sent on parser-ambiguous
// sharing evidence.
func TestReview20261229bMarkerlessDuplicateVisibilityNoDelete(t *testing.T) {
	deletes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			deletes++
			fmt.Fprint(w, `{"status":"success"}`)
			return
		}
		fmt.Fprint(w, `{"visibility":"public","visibility":"private","items":[{"BasketItem":{"id":12,"BasketId":14,"quantity":1}},{"BasketItem":{"id":99,"BasketId":14,"quantity":1}}]}`)
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice-fixture"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob-fixture"}}
	engine := replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})
	res, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine, Owner: alice, As: bob,
		Read:         models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/Baskets/14"},
		WriteURL:     srv.URL + "/api/BasketItems/12",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	})
	if deletes != 0 {
		t.Fatalf("DELETE sent on duplicate-key sharing evidence (%d deletes, res=%+v err=%v)", deletes, res, err)
	}
	if err == nil && res.Decision.Verdict == oracle.Confirmed {
		t.Fatalf("duplicate-key owner view confirmed: %+v", res)
	}
	if err == nil && !strings.Contains(strings.ToLower(res.Decision.Reason), "public") &&
		!strings.Contains(strings.ToLower(res.Decision.Reason), "ambiguous") &&
		!strings.Contains(strings.ToLower(res.Decision.Reason), "duplicat") {
		t.Fatalf("reason does not name the ambiguity: %q", res.Decision.Reason)
	}
}
