package stateverify

// Lane K wave2 (2026-12-30): false-confirmed write/delete
// probes — recorded credential carriers and shared-credential
// spellings that bfla already refuses, plus shared-with
// identity folding.

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

const wave2OwnerSecret = "owner-secret-123"

// wave2Lab deletes only when the request carries the
// owner's secret somewhere (body or X-JWT header) or
// presents as alice; bob alone is defended.
func wave2Lab(t *testing.T, fragment string) (*httptest.Server, string, *atomic.Int32) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	var deletes atomic.Int32
	var gone atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if gone.Load() {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"note-1","body":"secret ` + marker + `"` + fragment + `}`))
		case http.MethodDelete:
			deletes.Add(1)
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), wave2OwnerSecret) ||
				r.Header.Get("X-Jwt") == wave2OwnerSecret ||
				r.Header.Get("X-Custom") == wave2OwnerSecret ||
				strings.Contains(r.URL.Path, wave2OwnerSecret) ||
				r.Header.Get("Authorization") == "Bearer alice" ||
				r.Header.Get("Authorization") == "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:pw123456")) {
				gone.Store(true)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, marker, &deletes
}

func wave2Run(t *testing.T, srv *httptest.Server, marker string, alice, bob models.Identity, write models.Exchange) (Result, error) {
	t.Helper()
	if write.Method == "" {
		write.Method = "DELETE"
	}
	if write.URL == "" {
		write.URL = srv.URL + "/notes/note-1"
	}
	return Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: marker,
		Read:  models.Exchange{Method: "GET", URL: srv.URL + "/notes/note-1"},
		Write: write,
	})
}

func TestWave2RecordedCredentialCarriersRefused(t *testing.T) {
	alice, bob := laneAIdentities()
	for name, write := range map[string]models.Exchange{
		"refresh_token body":  {RequestBody: `{"refresh_token":"` + wave2OwnerSecret + `"}`},
		"client_secret body":  {RequestBody: `{"client_secret":"` + wave2OwnerSecret + `"}`},
		"duplicate token":     {RequestBody: `{"token":"","token":"` + wave2OwnerSecret + `"}`},
		"duplicate form":      {RequestBody: `token=&token=` + wave2OwnerSecret},
		"jwt header":          {RequestHeaders: []models.HeaderRecord{{Name: "X-JWT", Present: true, Value: wave2OwnerSecret}}},
		"fullwidth token hdr": {RequestHeaders: []models.HeaderRecord{{Name: "ｔoken", Present: true, Value: wave2OwnerSecret}}},
	} {
		srv, marker, deletes := wave2Lab(t, "")
		res, err := wave2Run(t, srv, marker, alice, bob, write)
		if err == nil {
			t.Errorf("%s: accepted, verdict=%s deletes=%d (want pre-traffic refusal)", name, res.Decision.Verdict, deletes.Load())
		}
		if deletes.Load() != 0 {
			t.Errorf("%s: %d DELETEs sent with recorded owner credential", name, deletes.Load())
		}
	}
	// Matrix-parameter carrier on both legs.
	srvM, markerM, deletesM := wave2Lab(t, "")
	_, errM := Run(context.Background(), Input{
		Engine: engine(), Owner: alice, As: bob, Marker: markerM,
		Read:  models.Exchange{Method: "GET", URL: srvM.URL + "/notes/note-1;token=" + wave2OwnerSecret},
		Write: models.Exchange{Method: "DELETE", URL: srvM.URL + "/notes/note-1;token=" + wave2OwnerSecret},
	})
	if errM == nil || deletesM.Load() != 0 {
		t.Errorf("matrix token carrier: err=%v deletes=%d, want pre-traffic refusal", errM, deletesM.Load())
	}
	// Positive control: plain bob DELETE is defended, not refused.
	srv, marker, deletes := wave2Lab(t, "")
	res, err := wave2Run(t, srv, marker, alice, bob, models.Exchange{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed || deletes.Load() != 1 {
		t.Errorf("positive control: %+v deletes=%d", res.Decision, deletes.Load())
	}
}

func TestWave2SharedCredentialSpellingsRefused(t *testing.T) {
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{
		"Authorization": "Bearer " + wave2OwnerSecret}}
	basic := base64.StdEncoding.EncodeToString([]byte("alice:pw123456"))
	for name, bob := range map[string]models.Identity{
		"owner secret under innocuous header": {Label: "bob", AuthHeaders: map[string]string{
			"Authorization": "Bearer bob", "X-Custom": wave2OwnerSecret}},
		"owner secret as cookie": {Label: "bob",
			AuthHeaders: map[string]string{"Authorization": "Bearer bob"},
			Cookies:     map[string]string{"theme": wave2OwnerSecret}},
	} {
		srv, marker, deletes := wave2Lab(t, "")
		_, err := wave2Run(t, srv, marker, alice, bob, models.Exchange{})
		if err == nil {
			t.Errorf("%s: accepted (deletes=%d)", name, deletes.Load())
		}
		if deletes.Load() != 0 {
			t.Errorf("%s: DELETE sent", name)
		}
	}
	// Basic payload vs decoded form.
	aliceBasic := models.Identity{Label: "alice", AuthHeaders: map[string]string{
		"Authorization": "Basic " + basic}}
	bobDecoded := models.Identity{Label: "bob", AuthHeaders: map[string]string{
		"Authorization": "Bearer alice:pw123456"}}
	srv, marker, deletes := wave2Lab(t, "")
	if _, err := wave2Run(t, srv, marker, aliceBasic, bobDecoded, models.Exchange{}); err == nil {
		t.Errorf("basic-vs-decoded shared credential accepted (deletes=%d)", deletes.Load())
	}
}

func TestWave2SharedWithFoldingSendsNoWrite(t *testing.T) {
	alice, bob := laneAIdentities()
	for name, fragment := range map[string]string{
		"uppercase":  `,"shared_with":["BOB"]`,
		"fullwidth":  `,"shared_with":["ｂｏｂ"]`,
		"cyrillic b": `,"shared_with":["\u0432ob"]`,
	} {
		srv, marker, deletes := wave2Lab(t, fragment)
		res, err := wave2Run(t, srv, marker, alice, bob, models.Exchange{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Decision.Verdict == oracle.Confirmed || deletes.Load() != 0 {
			t.Errorf("%s: verdict=%s deletes=%d, want no write against shared object", name, res.Decision.Verdict, deletes.Load())
		}
	}
}

// Markerless: B's DELETE is refused and changes nothing,
// but the post view carries duplicate deleted_at keys
// (set first, null last). A last-wins parser sees a live
// object; that must not confirm a soft delete.
func TestWave2MarkerlessDuplicateSoftDeleteNoConfirm(t *testing.T) {
	alice, bob := laneAIdentities()
	var attempted atomic.Bool
	var deletes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			if strings.Contains(r.Header.Get("Authorization"), "bob") {
				attempted.Store(true)
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success"}`))
			return
		}
		obj := `{"BasketItem":{"id":12,"BasketId":14,"quantity":1}}`
		if attempted.Load() {
			obj = `{"BasketItem":{"id":12,"BasketId":14,"quantity":1,"deleted_at":"2026-12-30T10:00:00Z","deleted_at":null}}`
		}
		_, _ = w.Write([]byte(`{"items":[` + obj + `,{"BasketItem":{"id":99,"BasketId":14,"quantity":1}}]}`))
	}))
	defer srv.Close()
	res, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine(), Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/api/Baskets/14"},
		WriteURL:     srv.URL + "/api/BasketItems/12",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict == oracle.Confirmed {
		t.Fatalf("duplicate deleted_at confirmed a refused delete: %+v deletes=%d", res.Decision, deletes.Load())
	}
}

// Boundaries of the aligned credential scan: ordinary
// payload/metadata fields stay allowed (a role-change
// write is exactly the BOLA shape under test).
func TestWave2CredentialScanBoundaries(t *testing.T) {
	for _, name := range []string{"author", "secretary", "token_type", "x-author-id"} {
		if authShaped(name) {
			t.Errorf("authShaped(%q) = true, want false", name)
		}
	}
	for _, body := range []string{
		`{"role":"admin"}`, `{"token_type":"bearer"}`, `{"author":"bob"}`,
	} {
		if bodyCarriesCredential(body) {
			t.Errorf("bodyCarriesCredential(%s) = true, want false", body)
		}
	}
	alice, bob := laneAIdentities()
	srv, marker, deletes := wave2Lab(t, "")
	res, err := wave2Run(t, srv, marker, alice, bob,
		models.Exchange{Method: "PUT", RequestBody: `{"role":"admin"}`})
	if err != nil {
		t.Fatalf("role payload write refused: %v", err)
	}
	if res.Decision.Verdict == oracle.Confirmed {
		t.Fatalf("defended lab confirmed role write: %+v deletes=%d", res.Decision, deletes.Load())
	}
}

// Markerless read leg carries the same credential bar.
func TestWave2MarkerlessReadCredentialRefused(t *testing.T) {
	alice, bob := laneAIdentities()
	srv, _, deletes := wave2Lab(t, "")
	_, err := RunMarkerlessDelete(context.Background(), MarkerlessInput{
		Engine: engine(), Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/api/Baskets/14?token=" + wave2OwnerSecret},
		WriteURL:     srv.URL + "/api/BasketItems/12",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	})
	if err == nil {
		t.Fatal("markerless read URL credential accepted")
	}
	if deletes.Load() != 0 {
		t.Fatalf("DELETE sent: %d", deletes.Load())
	}
}
