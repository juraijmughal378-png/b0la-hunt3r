package stateverify

// Delete lab module B modes (2026-12-20): 410
// tombstone and completed-async confirmed deletes,
// existence-hiding 404 and lying-204 defended shapes,
// mid-settle resurrection/delayed-async flapping, and
// throttled/session-expired attacker writes that must
// stay inconclusive rather than read as defended.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func TestDeleteLabModesModuleB(t *testing.T) {
	cases := []struct {
		mode          DeleteLabMode
		verdict       oracle.Verdict
		rule          string
		reportable    bool
		reproductions int
		writeStatus   int
		postStatus    int
	}{
		// Removal proven by owner post-state, whatever
		// the write status claimed.
		{DeleteLabVulnerableGone410, oracle.Confirmed, oracle.RuleStateDeleted, true, 2, 200, 410},
		{DeleteLabVulnerableAsyncCompleted, oracle.Confirmed, oracle.RuleStateDeleted, true, 2, 202, 404},
		// Nothing deleted: defended, even when the
		// status lies about success (204) or hides
		// existence (404).
		{DeleteLabDefendedNotFound, oracle.NotConfirmed, oracle.RuleStateUnchanged, false, 0, 404, 200},
		{DeleteLabLying204, oracle.NotConfirmed, oracle.RuleStateUnchanged, false, 0, 204, 200},
		// State flapped inside the settle window.
		{DeleteLabPartialResurrected, oracle.Inconclusive, oracle.RuleStateAmbiguous, false, 0, 204, 200},
		{DeleteLabPartialDelayedAsync, oracle.Inconclusive, oracle.RuleStateAmbiguous, false, 0, 202, 404},
		// The endpoint never judged authorization.
		{DeleteLabPartialRateLimited, oracle.Inconclusive, oracle.RuleStateAmbiguous, false, 0, 429, 200},
		{DeleteLabPartialSessionExpired, oracle.Inconclusive, oracle.RuleStateAmbiguous, false, 0, 401, 200},
	}
	for _, tc := range cases {
		t.Run(string(tc.mode), func(t *testing.T) {
			res, err := RunDeleteLab(context.Background(), tc.mode)
			if err != nil {
				t.Fatalf("RunDeleteLab(%s): %v", tc.mode, err)
			}
			d := res.Decision
			if d.Verdict != tc.verdict || d.Rule != tc.rule {
				t.Fatalf("verdict=%s rule=%s, want %s/%s (reason: %s)",
					d.Verdict, d.Rule, tc.verdict, tc.rule, d.Reason)
			}
			if d.Reportable != tc.reportable || d.Reproductions != tc.reproductions {
				t.Fatalf("reportable=%v reproductions=%d, want %v/%d",
					d.Reportable, d.Reproductions, tc.reportable, tc.reproductions)
			}
			if d.Class != oracle.ClassObjectDelete {
				t.Fatalf("class=%s, want %s", d.Class, oracle.ClassObjectDelete)
			}
			if len(res.Runs) != 2 || res.CrossDeleteAttempts != 2 {
				t.Fatalf("runs=%d crossDeletes=%d, want 2/2",
					len(res.Runs), res.CrossDeleteAttempts)
			}
			if !res.Controls.OwnerDeleteOK || !res.Controls.AttackerBaselineClean ||
				!res.Controls.UnauthenticatedClean {
				t.Fatalf("controls not clean: %+v", res.Controls)
			}
			if !res.CleanupVerified || res.ObjectsRemaining != 0 {
				t.Fatalf("cleanup verified=%v remaining=%d detail=%s",
					res.CleanupVerified, res.ObjectsRemaining, res.CleanupDetail)
			}
			for i, run := range res.Runs {
				if run.WriteStatus != tc.writeStatus || run.PostStatus != tc.postStatus {
					t.Fatalf("run %d write/post status=%d/%d, want %d/%d",
						i+1, run.WriteStatus, run.PostStatus, tc.writeStatus, tc.postStatus)
				}
				if !run.CleanupVerified {
					t.Fatalf("run %d cleanup: %s", i+1, run.CleanupDetail)
				}
				// Per-run verdicts must not outrun the
				// combined one: a confirmed combined
				// verdict needs both runs confirmed, and
				// no run of an inconclusive mode may be
				// reportable on its own.
				if tc.verdict == oracle.Confirmed && run.Decision.Verdict != oracle.Confirmed {
					t.Fatalf("run %d verdict=%s, want CONFIRMED", i+1, run.Decision.Verdict)
				}
				if run.Decision.Reportable {
					t.Fatalf("run %d single run reportable: %+v", i+1, run.Decision)
				}
			}
			if strings.Contains(fmt.Sprintf("%+v", res), "b0la-canary-") {
				t.Fatal("raw canary marker present in harness result")
			}
			if res.MarkerHash == "" || d.MarkerHash != res.MarkerHash {
				t.Fatalf("marker hash not bound: result=%q decision=%q", res.MarkerHash, d.MarkerHash)
			}
		})
	}
}

// DeleteLabModes is the enumeration Valid accepts:
// no duplicates, every entry valid, and near-miss
// spellings refused.
func TestDeleteLabModesEnumeration(t *testing.T) {
	modes := DeleteLabModes()
	if len(modes) != 18 {
		t.Fatalf("modes=%d, want 18", len(modes))
	}
	seen := map[DeleteLabMode]bool{}
	for _, m := range modes {
		if !m.Valid() {
			t.Fatalf("enumerated mode %s not Valid", m)
		}
		if seen[m] {
			t.Fatalf("duplicate mode %s", m)
		}
		seen[m] = true
		if _, err := NewDeleteLab(m); err != nil {
			t.Fatalf("NewDeleteLab(%s): %v", m, err)
		}
	}
	for _, bad := range []DeleteLabMode{
		"", "Vulnerable", "vulnerable ", " vulnerable",
		"partial-async-202", "defended_404", "gone",
	} {
		if bad.Valid() {
			t.Fatalf("mode %q valid, want refused", bad)
		}
	}
	// Mutating the returned slice must not corrupt the
	// enumeration.
	modes[0] = "tampered"
	if DeleteLabModes()[0] != DeleteLabVulnerable {
		t.Fatal("DeleteLabModes shares its backing slice")
	}
}

// Direct handler sequences for the two mid-settle
// shapes: the exact owner-read order the harness's
// settle polling observes.
func TestDeleteLabResurrectAndDelayedSequences(t *testing.T) {
	do := func(t *testing.T, srv *httptest.Server, method, path, user, body string) (int, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		if user != "" {
			req.Header.Set("Authorization", "Bearer "+user)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(raw)
	}
	plant := func(t *testing.T, srv *httptest.Server) {
		t.Helper()
		if status, _ := do(t, srv, http.MethodPost, "/objects", DeleteLabOwnerLabel, `{"body":"canary note"}`); status != http.StatusCreated {
			t.Fatalf("plant status=%d, want 201", status)
		}
	}

	t.Run("resurrected", func(t *testing.T) {
		lab, err := NewDeleteLab(DeleteLabPartialResurrected)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(lab.Handler())
		defer srv.Close()
		plant(t, srv)
		if status, _ := do(t, srv, http.MethodDelete, "/objects/obj-1", DeleteLabAttackerLabel, ""); status != http.StatusNoContent {
			t.Fatalf("attacker delete status=%d, want 204", status)
		}
		if status, _ := do(t, srv, http.MethodGet, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusNotFound {
			t.Fatalf("first owner read status=%d, want 404 (gone)", status)
		}
		if status, body := do(t, srv, http.MethodGet, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusOK ||
			!strings.Contains(body, "canary note") {
			t.Fatalf("second owner read status=%d body=%s, want resurrected 200", status, body)
		}
		// Owner cleanup still works after resurrection.
		if status, _ := do(t, srv, http.MethodDelete, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusNoContent {
			t.Fatalf("owner cleanup delete status=%d, want 204", status)
		}
		if lab.Remaining() != 0 {
			t.Fatalf("remaining=%d, want 0", lab.Remaining())
		}
	})

	t.Run("delayed async", func(t *testing.T) {
		lab, err := NewDeleteLab(DeleteLabPartialDelayedAsync)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(lab.Handler())
		defer srv.Close()
		plant(t, srv)
		if status, _ := do(t, srv, http.MethodDelete, "/objects/obj-1", DeleteLabAttackerLabel, ""); status != http.StatusAccepted {
			t.Fatalf("attacker delete status=%d, want 202", status)
		}
		if status, body := do(t, srv, http.MethodGet, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusOK ||
			!strings.Contains(body, "canary note") {
			t.Fatalf("first owner read status=%d body=%s, want still-present 200", status, body)
		}
		if status, _ := do(t, srv, http.MethodGet, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusNotFound {
			t.Fatalf("second owner read status=%d, want 404 (landed)", status)
		}
		if lab.Remaining() != 0 {
			t.Fatalf("remaining=%d, want 0", lab.Remaining())
		}
	})
}

// The systematic write-refusal guard in Run itself
// (not just via lab modes): a write answered
// 401/408/429/3xx/5xx that leaves the object unchanged
// is inconclusive, while a genuine authorization
// refusal (403/404) stays NOT_CONFIRMED.
func TestRunSystematicWriteRefusalInconclusive(t *testing.T) {
	for _, tc := range []struct {
		writeStatus int
		verdict     oracle.Verdict
	}{
		{401, oracle.Inconclusive},
		{408, oracle.Inconclusive},
		{429, oracle.Inconclusive},
		{302, oracle.Inconclusive},
		{500, oracle.Inconclusive},
		{503, oracle.Inconclusive},
		{403, oracle.NotConfirmed},
		{404, oracle.NotConfirmed},
		{409, oracle.NotConfirmed},
		{422, oracle.NotConfirmed},
	} {
		t.Run(fmt.Sprintf("write_%d", tc.writeStatus), func(t *testing.T) {
			marker, err := canary.Mint()
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				switch {
				case r.Method == http.MethodGet && user == DeleteLabOwnerLabel:
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprintf(w, `{"id":"obj-1","body":"note %s"}`, marker)
				case r.Method == http.MethodDelete:
					if tc.writeStatus == 302 {
						w.Header().Set("Location", "/login")
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.writeStatus)
					fmt.Fprint(w, `{"error":"refused"}`)
				default:
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, `{"error":"not found"}`)
				}
			}))
			defer srv.Close()
			owner := models.Identity{Label: DeleteLabOwnerLabel,
				AuthHeaders: map[string]string{"Authorization": "Bearer " + DeleteLabOwnerLabel}}
			attacker := models.Identity{Label: DeleteLabAttackerLabel,
				AuthHeaders: map[string]string{"Authorization": "Bearer " + DeleteLabAttackerLabel}}
			res, err := Run(context.Background(), Input{
				Engine: replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1}),
				Owner:  owner, As: attacker, Marker: marker,
				Read:  models.Exchange{Method: http.MethodGet, URL: srv.URL + "/objects/obj-1"},
				Write: models.Exchange{Method: http.MethodDelete, URL: srv.URL + "/objects/obj-1"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.Decision.Verdict != tc.verdict {
				t.Fatalf("write %d: verdict=%s rule=%s, want %s (reason: %s)",
					tc.writeStatus, res.Decision.Verdict, res.Decision.Rule, tc.verdict, res.Decision.Reason)
			}
			if res.Decision.Reportable {
				t.Fatalf("write %d: reportable: %+v", tc.writeStatus, res.Decision)
			}
			if !res.CleanupVerified {
				t.Fatalf("write %d: cleanup not verified: %s", tc.writeStatus, res.CleanupDetail)
			}
		})
	}
}
