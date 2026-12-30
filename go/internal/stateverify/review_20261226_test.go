package stateverify

// Adversarial review 2026-12-26 (wave 2): false-CONFIRMED /
// false-enforced write & delete shapes not covered by the
// 2026-12-25 tunnel gate.
//
// Holes pinned here:
//   - JSON tunnel keys spelled with \uXXXX escapes
//     ("\u005fmethod") and array values ({"_method":["DELETE"]})
//     are read as _method=DELETE by a JSON parser but missed
//     by the raw-text tunnel regex, so a recorded PUT really
//     deletes while the verdict binds object_write; the same
//     for tunnel names other frameworks honour
//     (x-http-method-override / http_method_override as form
//     or JSON fields).
//   - the snapshot read gate scanned only the URL query: a
//     matrix carrier (/notes/note-1;_method=DELETE or
//     ;query=mutation{...}) turned the owner pre-state GET
//     into a delete/mutation that destroyed the canary
//     before the write under test.
//   - sameObjectTarget allowed any child depth, so
//     DELETE /notes/note-1/comments/comment-9 bound as the
//     canary object: deleting someone else's child (and a
//     parent hash move from a comment count) confirmed as
//     an object delete/write of the canary.
//   - markerless writeURLBindsToken accepted the token id
//     as ANY path segment, so DELETE /items/12/comments/34
//     (or a matrix tunnel after the id) bound to object 12
//     while deleting the child / invoking GET.
//   - a markerless DELETE answered 202 with the object
//     intact judged NOT_CONFIRMED: async acceptance is not
//     enforcement (mirrors JudgeWrite/JudgeRun 202 rules).
//   - a write answered 202 with the post-state unchanged
//     reported CleanupVerified: the pending async effect
//     may still land on the canary after the run.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// matrixLab honours matrix/query _method tunnels and a
// GraphQL mutation carrier, and deletes on effective DELETE.
type matrixLab struct {
	mu     sync.Mutex
	hits   int
	exists bool
	body   string
}

func (l *matrixLab) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		effective := r.Method
		raw := r.URL.RequestURI()
		if strings.Contains(raw, "_method=DELETE") ||
			strings.Contains(raw, "query=mutation") {
			effective = http.MethodDelete
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.hits++
		switch effective {
		case http.MethodGet:
			if !l.exists {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"error":"not found"}`)
				return
			}
			fmt.Fprintf(w, `{"id":"note-1","body":%q}`, l.body)
		case http.MethodDelete:
			l.exists = false
			w.WriteHeader(http.StatusNoContent)
		default:
			fmt.Fprintf(w, `{"id":"note-1","body":%q}`, l.body)
		}
	})
}

func matrixSetup(t *testing.T) (*matrixLab, *httptest.Server, string, models.Identity, models.Identity) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	l := &matrixLab{exists: true, body: "secret " + marker}
	srv := httptest.NewServer(l.handler())
	t.Cleanup(srv.Close)
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "lab-alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "lab-bob"}}
	return l, srv, marker, alice, bob
}

func (l *matrixLab) state() (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hits, l.exists
}

func TestReview20261226JSONTunnelSpellingsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"unicode-escaped key":   `{"\u005fmethod":"DELETE","body":"pwned"}`,
		"unicode-escaped name2": `{"method\u005foverride":"DELETE"}`,
		"array value":           `{"_method":["DELETE"],"body":"pwned"}`,
		"override form name":    `x-http-method-override=DELETE`,
		"http_method_override":  `http_method_override=DELETE`,
		"json override name":    `{"x-http-method-override":"DELETE"}`,
	} {
		t.Run(name, func(t *testing.T) {
			l, srv, marker, alice, bob := matrixSetup(t)
			_, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
				Write: models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: body},
			})
			if err == nil {
				t.Fatal("tunnel spelling accepted")
			}
			if hits, exists := l.state(); hits != 0 || !exists {
				t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
			}
		})
	}
	// Restore leg, same spellings.
	l, srv, marker, alice, bob := matrixSetup(t)
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1",
		RequestBody: `{"\u005fmethod":"DELETE","body":"secret ` + marker + `"}`}
	_, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write:   models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
		Restore: &restore,
	})
	if err == nil {
		t.Fatal("restore unicode-escaped tunnel accepted")
	}
	if hits, exists := l.state(); hits != 0 || !exists {
		t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
	}
}

func TestReview20261226SnapshotMatrixCarrierRefused(t *testing.T) {
	for name, suffix := range map[string]string{
		"matrix _method":   ";_method=DELETE",
		"matrix mutation":  ";query=mutation%7BdeleteNote%7D",
		"matrix doc_id":    ";doc_id=abc123",
		"matrix extension": ";extensions=%7B%22persistedQuery%22%3A%7B%7D%7D",
	} {
		t.Run(name, func(t *testing.T) {
			l, srv, marker, alice, bob := matrixSetup(t)
			url := srv.URL + "/notes/note-1" + suffix
			_, err := Run(context.Background(), Input{
				Engine: engine(), Owner: alice, As: bob, Marker: marker,
				Read:  models.Exchange{Method: "GET", URL: url},
				Write: models.Exchange{Method: "DELETE", URL: url},
			})
			if err == nil {
				t.Fatal("snapshot matrix carrier accepted")
			}
			if hits, exists := l.state(); hits != 0 || !exists {
				t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
			}
		})
	}
}

func TestReview20261226ChildSubObjectWriteUnbound(t *testing.T) {
	for _, writeURL := range []string{
		"http://h/notes/note-1/comments/comment-9",
		"http://h/notes/note-1/attachments/file-2",
		"http://h/notes/note-1/comment-9",
		"http://h/notes/note-1/share/user-2",
	} {
		if sameObjectTarget("http://h/notes/note-1", writeURL) {
			t.Errorf("child sub-object %s bound as canary object", writeURL)
		}
	}
	// Action suffixes on the object itself still bind.
	for _, writeURL := range []string{
		"http://h/notes/note-1",
		"http://h/notes/note-1/trash",
		"http://h/notes/note-1/archive",
		"http://h/notes/note-1/comments",
	} {
		if !sameObjectTarget("http://h/notes/note-1", writeURL) {
			t.Errorf("object action %s no longer binds", writeURL)
		}
	}
	// End to end: the child delete is refused before traffic.
	l, srv, marker, alice, bob := matrixSetup(t)
	_, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv.URL + "/notes/note-1/comments/comment-9"},
	})
	if err == nil {
		t.Fatal("child sub-object delete accepted")
	}
	if hits, exists := l.state(); hits != 0 || !exists {
		t.Fatalf("traffic/state moved: hits=%d exists=%v", hits, exists)
	}
}

func TestReview20261226MarkerlessIDMustBeLastSegment(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1/items/12/comments/34",
		"http://127.0.0.1/users/12/notes/99",
		"http://127.0.0.1/items/12;_method=GET",
		"http://127.0.0.1/items/12/trash",
	} {
		if writeURLBindsToken(u, `{"id":12,"quantity":1}`) {
			t.Errorf("markerless DELETE %s bound to object 12", u)
		}
	}
	if !writeURLBindsToken("http://127.0.0.1/items/12", `{"id":12,"quantity":1}`) {
		t.Error("markerless DELETE of the object itself no longer binds")
	}
	if !writeURLBindsToken("http://127.0.0.1/items/12/", `{"id":12,"quantity":1}`) {
		t.Error("trailing-slash markerless DELETE no longer binds")
	}
}

// markerlessLab26 serves a basket list; cross DELETE status
// is scripted, owner DELETE really removes the object.
type markerlessLab26 struct {
	mu         sync.Mutex
	present    bool
	crossCode  int
	ownerLabel string
}

func (l *markerlessLab26) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch r.Method {
		case http.MethodGet:
			if l.present {
				fmt.Fprint(w, `{"items":[{"id":12,"BasketId":7,"quantity":1},{"id":34,"BasketId":7,"quantity":2}]}`)
			} else {
				fmt.Fprint(w, `{"items":[{"id":34,"BasketId":7,"quantity":2}]}`)
			}
		case http.MethodDelete:
			if user == l.ownerLabel {
				l.present = false
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if l.crossCode == http.StatusNoContent {
				l.present = false
			}
			w.WriteHeader(l.crossCode)
			fmt.Fprint(w, `{"ok":true}`)
		}
	})
}

func markerless26(t *testing.T, crossCode int) (MarkerlessResult, error) {
	t.Helper()
	l := &markerlessLab26{present: true, crossCode: crossCode, ownerLabel: "alice"}
	srv := httptest.NewServer(l.handler())
	t.Cleanup(srv.Close)
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer bob"}}
	return RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine(), Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/basket/items"},
		WriteURL:     srv.URL + "/basket/items/12",
		ObjectToken:  `{"id":12,"BasketId":7,"quantity":1}`,
		ControlToken: `{"id":34,"BasketId":7,"quantity":2}`,
	})
}

func TestReview20261226MarkerlessAsync202NeverDefended(t *testing.T) {
	res, err := markerless26(t, http.StatusAccepted)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("202 intact markerless delete = %+v, want INCONCLUSIVE", res.Decision)
	}
	// Positive controls: genuine delete confirms, genuine
	// refusal stays NOT_CONFIRMED, both with cleanup verified.
	res, err = markerless26(t, http.StatusNoContent)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.CleanupVerified {
		t.Fatalf("genuine markerless delete = %+v cleanup=%v", res.Decision, res.CleanupVerified)
	}
	res, err = markerless26(t, http.StatusForbidden)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed || !res.CleanupVerified {
		t.Fatalf("defended markerless delete = %+v cleanup=%v", res.Decision, res.CleanupVerified)
	}
}

func TestReview20261226Async202CleanupNotVerified(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			fmt.Fprintf(w, `{"id":"note-1","body":"secret %s"}`, marker)
		case http.MethodPut:
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, `{"status":"accepted"}`)
		}
	}))
	defer srv.Close()
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "lab-alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "lab-bob"}}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive {
		t.Fatalf("202 unchanged write = %+v, want INCONCLUSIVE", res.Decision)
	}
	if res.CleanupVerified {
		t.Fatalf("cleanup verified over a pending async write: %q", res.CleanupDetail)
	}
}

// Positive controls for the whole lane: a genuine cross-
// identity write still confirms with verified cleanup, and
// a genuine refusal still judges NOT_CONFIRMED.
func TestReview20261226GenuineWriteAndRefusalStillJudge(t *testing.T) {
	srv, marker, alice, bob := setup(t, true)
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1",
		RequestBody: `{"body":"secret ` + marker + `"}`}
	res, err := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:    models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write:   models.Exchange{Method: "PUT", URL: srv.URL + "/notes/note-1", RequestBody: `{"body":"pwned"}`},
		Restore: &restore,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.CleanupVerified {
		t.Fatalf("genuine write = %+v cleanup=%q", res.Decision, res.CleanupDetail)
	}

	srv2, marker2, alice2, bob2 := setup(t, false)
	res, err = Run(context.Background(), Input{
		Engine: engine(), Owner: alice2, As: bob2, Marker: marker2,
		Read:  models.Exchange{Method: "GET", URL: srv2.URL + "/notes/note-1"},
		Write: models.Exchange{Method: "DELETE", URL: srv2.URL + "/notes/note-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed || !res.CleanupVerified {
		t.Fatalf("genuine refusal = %+v cleanup=%q", res.Decision, res.CleanupDetail)
	}
}
