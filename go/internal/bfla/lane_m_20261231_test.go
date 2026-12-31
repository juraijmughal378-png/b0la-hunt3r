package bfla

// Lane M 2026-12-31: soft-delete state proof and write
// success masked by a refusal response. A low-privilege
// DELETE that soft-deletes (row survives with deleted_at
// set, proof value still in the admin read-back) read as
// "effect absent never happened" — verifyPresence counted
// the value present inside a deleted row.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func TestLaneMSoftDeleteExpectAbsentConfirmedMaskedByRefusal(t *testing.T) {
	var mu sync.Mutex
	deleted := false
	const value = "seeded-soft-item-value"
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/item/1234567890123456789", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !isAuthed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		mu.Lock()
		deleted = true
		mu.Unlock()
		if isAdmin(r) {
			fmt.Fprint(w, `{"deleted":true}`)
			return
		}
		// Write success masked by refusal: bob's delete
		// landed, the response claims forbidden.
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":"forbidden"}`)
	})
	mux.HandleFunc("/admin/item-state", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if deleted {
			fmt.Fprintf(w, `{"item":{"id":1234567890123456789,"name":%q,"deleted_at":"2026-12-31T10:00:00Z"}}`, value)
		} else {
			fmt.Fprintf(w, `{"item":{"id":1234567890123456789,"name":%q,"deleted_at":null}}`, value)
		}
	})
	mux.HandleFunc("/admin/item/restore", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		deleted = false
		mu.Unlock()
		fmt.Fprint(w, `{"restored":true}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := Run(context.Background(), Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:      models.Exchange{Method: "DELETE", URL: srv.URL + "/admin/item/1234567890123456789"},
		ExpectAbsent: value,
		VerifyURL:    srv.URL + "/admin/item-state",
		Restore:      &models.Exchange{Method: "POST", URL: srv.URL + "/admin/item/restore", RequestBody: `{}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed {
		t.Fatalf("soft-delete masked by 403 decision = %+v, want CONFIRMED", res.Decision)
	}
	if !res.CleanupVerified {
		t.Fatalf("cleanup not verified: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if deleted {
		t.Fatal("item left soft-deleted after probe")
	}
}

// Positive control: a live row carrying the value is
// present; the same row soft-deleted is absent; a deleted
// sibling does not hide a live proof row.
func TestLaneMVerifyPresenceSoftDeletedRow(t *testing.T) {
	const value = "seeded-soft-item-value"
	cases := []struct {
		body    string
		present bool
	}{
		{`{"item":{"name":"` + value + `","deleted_at":null}}`, true},
		{`{"item":{"name":"` + value + `","deleted_at":"2026-12-31T10:00:00Z"}}`, false},
		{`{"items":[{"name":"other","deleted_at":"2026-12-31T10:00:00Z"},{"name":"` + value + `"}]}`, true},
		{`{"item":{"name":"` + value + `","status":"deleted"}}`, false},
		{`{"item":{"name":"` + value + `","is_deleted":true}}`, false},
		{`{"item":{"meta":{"name":"` + value + `"},"archived_at":"2026-12-31T10:00:00Z"}}`, false},
		{`{"item":{"name":"` + value + `","deleted_by":1234567890123456789}}`, false},
	}
	for _, tc := range cases {
		present, readable := verifyPresence(replay.Result{Exchange: models.Exchange{Status: 200, ResponseBody: tc.body}}, value)
		if !readable || present != tc.present {
			t.Fatalf("body %s: present=%v readable=%v, want present=%v", tc.body, present, readable, tc.present)
		}
	}
}

func TestLaneMDoubleEncodedGraphQLCarrierRefused(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if !isAuthed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"secret":%q}`, "privileged-proof-value")
	}))
	defer srv.Close()
	_, err := Run(context.Background(), Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "GET", URL: srv.URL + "/admin/users?%2571uery=mutation%7BdeleteUser%7D"},
		ExpectContains: "privileged-proof-value",
	})
	if err == nil || atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("double-encoded mutation carrier accepted: err=%v hits=%d", err, hits)
	}
}

func TestLaneMVerifyPresenceUnreadableShells(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{206, `[]`},
		{202, `{"status":"pending"}`},
		{204, ``},
		{200, `{"success":false,"error":"session expired"}`},
	} {
		_, readable := verifyPresence(replay.Result{Exchange: models.Exchange{
			Status: tc.status, ResponseBody: tc.body}}, "seeded-soft-item-value")
		if readable {
			t.Fatalf("status %d body %s readable, want unreadable", tc.status, tc.body)
		}
	}
	// Control: plain 200 row readable.
	if _, readable := verifyPresence(replay.Result{Exchange: models.Exchange{
		Status: 200, ResponseBody: `{"name":"seeded-soft-item-value"}`}}, "seeded-soft-item-value"); !readable {
		t.Fatal("plain 200 verify read unreadable")
	}
}

func TestLaneMSystematicRequestShapeStatuses(t *testing.T) {
	for _, status := range []int{411, 413, 414, 415, 416, 417, 431} {
		o := RunObservation{
			AdminLabel: "admin", LowLabel: "bob", Method: "DELETE",
			ProofKind: ProofState, ProofHash: strings.Repeat("a", 64), BaselineOK: true,
			Low: legObs{Status: 200, EffectPresent: true}, Unauth: legObs{Status: status},
		}
		if d := JudgeRun(o); d.Verdict == oracle.Confirmed {
			t.Fatalf("unauth %d confirmed: %+v", status, d)
		}
		o.Low = legObs{Status: status}
		o.Unauth = legObs{Status: 403}
		if d := JudgeRun(o); d.Verdict == oracle.NotConfirmed {
			t.Fatalf("low %d no-effect judged defended: %+v", status, d)
		}
	}
}

func TestLaneMArchiveSpellingsAndErrorShellsWave2(t *testing.T) {
	const value = "seeded-soft-item-value"
	for _, body := range []string{
		`{"item":{"name":"` + value + `","status":"archived"}}`,
		`{"item":{"name":"` + value + `","archived":true}}`,
		`{"item":{"name":"` + value + `","archivedAt":"2026-12-31T10:00:00Z"}}`,
		`{"item":{"name":"` + value + `","isArchived":true}}`,
		`{"item":{"name":"` + value + `","state":"removed"}}`,
		`{"item":{"name":"` + value + `","is_deleted":"on"}}`,
		`{"item":{"name":"` + value + `","is_deleted":2}}`,
		`{"item":{"id":1234567890123456789,"deleted_at":"2026-12-31T10:00:00Z"}}`,
	} {
		proof := value
		if strings.Contains(body, `"id":123`) {
			proof = "1234567890123456789"
		}
		present, readable := verifyPresence(replay.Result{Exchange: models.Exchange{Status: 200, ResponseBody: body}}, proof)
		if present || !readable {
			t.Fatalf("%s present=%v readable=%v, want absent readable", body, present, readable)
		}
	}
	// Live control stays present.
	present, readable := verifyPresence(replay.Result{Exchange: models.Exchange{Status: 200,
		ResponseBody: `{"item":{"name":"` + value + `","status":"active"}}`}}, value)
	if !present || !readable {
		t.Fatalf("live control present=%v readable=%v", present, readable)
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{200, `{"data":null,"errors":[{"message":"forbidden"}]}`},
		{200, `{"errors":[{"message":"forbidden"}]}`},
		{200, `Forbidden`},
		{200, `<html><title>Sign in</title><form>login</form></html>`},
		{207, `{"item":null}`},
		{208, `{"item":null}`},
		{226, `{"item":null}`},
	} {
		_, readable := verifyPresence(replay.Result{Exchange: models.Exchange{Status: tc.status, ResponseBody: tc.body}}, value)
		if readable {
			t.Fatalf("shell %d %s readable, want unreadable", tc.status, tc.body)
		}
	}
}
