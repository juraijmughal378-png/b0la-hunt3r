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

func basketServer(defended bool) *httptest.Server {
	items := map[string]bool{"12": true, "13": true, "99": true}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			id := strings.TrimPrefix(r.URL.Path, "/api/BasketItems/")
			if defended && r.Header.Get("Authorization") != "Bearer alice" {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error":"not yours"}`)
				return
			}
			delete(items, id)
			fmt.Fprint(w, `{"status":"success"}`)
			return
		}
		parts := []string{}
		for _, id := range []string{"12", "13", "99"} {
			if items[id] {
				parts = append(parts, fmt.Sprintf(`{"BasketItem":{"id":%s,"BasketId":14,"quantity":1}}`, id))
			}
		}
		fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(parts, ","))
	}))
}

func TestRunMarkerlessDeleteConfirmedTwiceAndDefended(t *testing.T) {
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	engine := replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})
	srv := basketServer(false)
	defer srv.Close()
	run := func(id string) MarkerlessResult {
		res, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
			Engine: engine, Owner: alice, As: bob,
			Read:         models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/Baskets/14"},
			WriteURL:     srv.URL + "/api/BasketItems/" + id,
			ObjectToken:  `"BasketItem":{"id":` + id + `,"BasketId":14`,
			ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	first, second := run("12"), run("13")
	if first.Decision.Verdict != oracle.Confirmed || !first.CleanupVerified {
		t.Fatalf("first=%+v", first)
	}
	combined := oracle.CombineMarkerless(first.Decision, second.Decision)
	if !combined.Reportable || combined.Class != oracle.ClassObjectDelete {
		t.Fatalf("combined=%+v", combined)
	}
	// Defended: NOT_CONFIRMED, owner cleanup verified.
	srv2 := basketServer(true)
	defer srv2.Close()
	res, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine, Owner: alice, As: bob,
		Read:         models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv2.URL + "/api/Baskets/14"},
		WriteURL:     srv2.URL + "/api/BasketItems/12",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed || !res.CleanupVerified {
		t.Fatalf("defended=%+v", res)
	}
	// Missing object token refuses before write traffic.
	if _, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine, Owner: alice, As: bob,
		Read:         models.Exchange{IdentityLabel: "alice", Method: "GET", URL: srv2.URL + "/api/Baskets/14"},
		WriteURL:     srv2.URL + "/api/BasketItems/77",
		ObjectToken:  `"BasketItem":{"id":77,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	}); err == nil {
		t.Fatal("missing object token not refused")
	}
}

func TestRunMarkerlessDeleteRefusesSharedCredentialAndUnbound(t *testing.T) {
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer same"}}
	bobSame := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer same"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	engine := replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})
	srv := basketServer(false)
	defer srv.Close()
	base := MarkerlessInput{
		Engine: engine, Owner: alice, As: bobSame,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/api/Baskets/14"},
		WriteURL:     srv.URL + "/api/BasketItems/12",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	}
	if _, err := RunMarkerlessDelete(context.Background(), base); err == nil {
		t.Fatal("shared credential not refused")
	}
	base.As = bob
	base.WriteURL = srv.URL + "/api/BasketItems/777"
	if _, err := RunMarkerlessDelete(context.Background(), base); err == nil {
		t.Fatal("unbound write URL not refused")
	}
}
