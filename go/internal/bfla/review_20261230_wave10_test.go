package bfla

// Lane BS wave10 (2026-12-30), second pass, different
// angles: bound second run, shared_with, admin path.
//   - A shared_with / public declaration in the
//     unauthenticated control body (which carries no
//     proof value, so the needle-ancestor check never
//     ran on it) was ignored and the probe confirmed.
//   - The bound second run bound method+URL+body+proof
//     but not the response object: run 1 and run 2
//     serving the proof on different objects (id 1 vs
//     id 2) still reproduced as one finding.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func wave10Run(t *testing.T, unauthBody string, lowID func(hit int) int) oracle.Decision {
	t.Helper()
	proof := "admin-only-" + "private-value"
	lowHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/b0la-negative-control"):
			fmt.Fprint(w, `{"ok":true}`)
		case r.Header.Get("Authorization") == "":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, unauthBody)
		case isAdmin(r):
			fmt.Fprintf(w, `{"id":1,"secret":%q}`, proof)
		default:
			lowHits++
			fmt.Fprintf(w, `{"id":%d,"secret":%q}`, lowID(lowHits), proof)
		}
	}))
	defer srv.Close()
	res, err := Run(context.Background(), Input{
		Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "GET", URL: srv.URL + "/admin/users"},
		ExpectContains: proof,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Decision
}

func TestWave10UnauthSharedDeclNoConfirm(t *testing.T) {
	for name, unauthBody := range map[string]string{
		"shared_with": `{"error":"forbidden","shared_with":["bob"]}`,
		"public":      `{"error":"forbidden","visibility":"public"}`,
	} {
		d := wave10Run(t, unauthBody, func(int) int { return 1 })
		if d.Verdict == oracle.Confirmed {
			t.Errorf("%s: unauth-leg declaration ignored, confirmed: %+v", name, d)
		}
	}
}

func TestWave10SecondRunObjectSwapNoConfirm(t *testing.T) {
	d := wave10Run(t, `{"error":"forbidden"}`, func(hit int) int { return hit })
	if d.Verdict == oracle.Confirmed {
		t.Fatalf("proof on different response objects across runs confirmed: %+v", d)
	}
}

// Positive control: clean unauth control and the same
// response object on both low runs still confirms.
func TestWave10CleanProofStillConfirms(t *testing.T) {
	d := wave10Run(t, `{"error":"forbidden"}`, func(int) int { return 1 })
	if d.Verdict != oracle.Confirmed || !d.Reportable {
		t.Fatalf("clean proof did not confirm: %+v", d)
	}
}
