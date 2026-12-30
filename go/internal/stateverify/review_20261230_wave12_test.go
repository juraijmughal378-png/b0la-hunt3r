package stateverify

// Lane CJ wave12 (2026-12-30), third pass: the snapshot
// read gate judged tunnel carriers in the URL query by
// a narrower name list than the write/restore tunnel
// gate (only _method / method_override, single-decoded),
// so http_method_override / x-http-method-override /
// x-method-override query parameters — and double-encoded
// spellings of any carrier name — turned the owner
// pre-state GET into a tunnelled delete/mutation on
// frameworks honouring those names, destroying the
// canary before the write under test. The matrix-path
// scan likewise single-decoded carrier names.

import (
	"context"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave12SnapshotQueryTunnelSpellingsRefused(t *testing.T) {
	base := "http://127.0.0.1/notes/note-1"
	for name, suffix := range map[string]string{
		"http_method_override":    "?http_method_override=DELETE",
		"x-http-method-override":  "?x-http-method-override=DELETE",
		"x-method-override":       "?x-method-override=DELETE",
		"double-encoded _method":  "?%255fmethod=DELETE",
		"double-encoded http_":    "?%2568ttp_method_override=DELETE",
		"double-encoded query":    "?%2571uery=mutation%7BdeleteNote%7D",
		"double-encoded doc_id":   "?%2564oc_id=abc123",
		"matrix double-encoded":   ";%255fmethod=DELETE",
		"bracketed http override": "?http_method_override[]=DELETE",
	} {
		ex := models.Exchange{Method: "GET", URL: base + suffix}
		if snapshotReadSafe(ex) {
			t.Errorf("%s: snapshotReadSafe = true, want refusal", name)
		}
	}
}

// The refusal must fire before any traffic, not merely
// in the gate predicate. Markerless delete is the shape
// where the read URL query is not bound to the write URL,
// so a tunnelled owner snapshot would really be sent.
func TestWave12SnapshotTunnelRunRefusedBeforeTraffic(t *testing.T) {
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	srv := basketServer(false)
	defer srv.Close()
	_, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine(), Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/api/Baskets/14?http_method_override=DELETE"},
		WriteURL:     srv.URL + "/api/BasketItems/12",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	})
	if err == nil {
		t.Fatal("snapshot tunnel spelling accepted")
	}
}

// Positive control: ordinary parameters and a single
// GraphQL query carrier stay safe reads.
func TestWave12SnapshotOrdinaryParamsStillSafe(t *testing.T) {
	base := "http://127.0.0.1/notes/note-1"
	for name, suffix := range map[string]string{
		"plain":              "",
		"filter":             "?filter=admin",
		"override note":      "?method_override_note=DELETE",
		"matrix jsessionid":  ";jsessionid=abc123",
		"graphql query":      "?query=query%20Me%20%7B%20me%20%7D&operationName=Me",
		"double-encoded doc": "?%2571uery=query%20Me%20%7B%20me%20%7D&operationName=Me",
	} {
		ex := models.Exchange{Method: "GET", URL: base + suffix}
		if !snapshotReadSafe(ex) {
			t.Errorf("%s: snapshotReadSafe = false, want safe", name)
		}
	}
}
