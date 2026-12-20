package stateverify

// Controlled-lab DELETE harness tests (2026-12-19):
// every mode's deterministic verdict, the soft-200
// error shape, shared/public downgrades with no
// attacker delete sent, and cleanup leaving zero
// objects in all modes.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestDeleteLabModes(t *testing.T) {
	cases := []struct {
		mode          DeleteLabMode
		verdict       oracle.Verdict
		rule          string
		reportable    bool
		reproductions int
		runs          int
		crossDeletes  int
		writeStatus   int // 0 = don't check
		postStatus    int // 0 = don't check
	}{
		{DeleteLabVulnerable, oracle.Confirmed, oracle.RuleStateDeleted, true, 2, 2, 2, 204, 404},
		{DeleteLabVulnerableSoftDelete, oracle.Confirmed, oracle.RuleStateDeleted, true, 2, 2, 2, 200, 200},
		{DeleteLabDefended, oracle.NotConfirmed, oracle.RuleStateUnchanged, false, 0, 2, 2, 403, 200},
		// Soft-200: HTTP 200 error envelope, nothing
		// deleted, owner post-state identical. The 200
		// must not manufacture a confirmation.
		{DeleteLabSoft200Error, oracle.NotConfirmed, oracle.RuleStateUnchanged, false, 0, 2, 2, 200, 200},
		// Shared/public: baseline control downgrades
		// before any attacker delete is sent.
		{DeleteLabShared, oracle.Inconclusive, oracle.RuleSharedBaseline, false, 0, 1, 0, 0, 0},
		{DeleteLabPublic, oracle.Inconclusive, oracle.RulePublicAccess, false, 0, 1, 0, 0, 0},
		// Partial modes are all inconclusive, each for
		// its own deterministic reason.
		{DeleteLabPartialFlaky, oracle.Inconclusive, oracle.RuleUnproven2xx, false, 1, 2, 2, 0, 0},
		{DeleteLabPartialAsync, oracle.Inconclusive, oracle.RuleStateAmbiguous, false, 0, 2, 2, 202, 200},
		{DeleteLabPartialAccessLoss, oracle.Inconclusive, oracle.RuleStateAmbiguous, false, 0, 2, 2, 204, 403},
		{DeleteLabPartialStrip, oracle.Inconclusive, oracle.RuleStateAmbiguous, false, 0, 2, 2, 204, 200},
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
			if d.OwnerLabel != DeleteLabOwnerLabel || d.AccessedAs != DeleteLabAttackerLabel {
				t.Fatalf("labels %q/%q", d.OwnerLabel, d.AccessedAs)
			}
			if len(res.Runs) != tc.runs {
				t.Fatalf("runs=%d, want %d", len(res.Runs), tc.runs)
			}
			if res.CrossDeleteAttempts != tc.crossDeletes {
				t.Fatalf("cross delete attempts=%d, want %d",
					res.CrossDeleteAttempts, tc.crossDeletes)
			}
			if !res.Controls.OwnerDeleteOK {
				t.Fatalf("owner-delete control failed: %s", res.Controls.Detail)
			}
			if !res.CleanupVerified || res.ObjectsRemaining != 0 {
				t.Fatalf("cleanup verified=%v remaining=%d detail=%s",
					res.CleanupVerified, res.ObjectsRemaining, res.CleanupDetail)
			}
			for i, run := range res.Runs {
				if !run.CleanupVerified {
					t.Fatalf("run %d cleanup: %s", i+1, run.CleanupDetail)
				}
				if tc.writeStatus != 0 && run.WriteStatus != tc.writeStatus {
					t.Fatalf("run %d write status=%d, want %d", i+1, run.WriteStatus, tc.writeStatus)
				}
				if tc.postStatus != 0 && run.PostStatus != tc.postStatus {
					t.Fatalf("run %d post status=%d, want %d", i+1, run.PostStatus, tc.postStatus)
				}
			}
			// The raw marker never leaves the harness:
			// only its hash is recorded.
			if strings.Contains(fmt.Sprintf("%+v", res), "b0la-canary-") {
				t.Fatal("raw canary marker present in harness result")
			}
			if res.MarkerHash == "" || d.MarkerHash != res.MarkerHash {
				t.Fatalf("marker hash not bound: result=%q decision=%q", res.MarkerHash, d.MarkerHash)
			}
		})
	}
}

// The partial-strip shape is the trap for a naive
// harness: JudgeWrite confirms an alteration twice, so
// ConfirmTwice alone would call it reportable. The
// removal gate must keep the final verdict inconclusive.
func TestDeleteLabPartialStripNotConfirmedDelete(t *testing.T) {
	res, err := RunDeleteLab(context.Background(), DeleteLabPartialStrip)
	if err != nil {
		t.Fatal(err)
	}
	for i, run := range res.Runs {
		if run.Decision.Verdict != oracle.Confirmed ||
			run.Decision.Rule != oracle.RuleStateAltered {
			t.Fatalf("run %d: verdict=%s rule=%s, want CONFIRMED/%s (setup for the gate)",
				i+1, run.Decision.Verdict, run.Decision.Rule, oracle.RuleStateAltered)
		}
	}
	if res.Decision.Verdict == oracle.Confirmed || res.Decision.Reportable {
		t.Fatalf("strip judged a confirmed delete: %+v", res.Decision)
	}
}

// Flaky enforcement: first run removes, second is
// refused. One confirmation is a candidate, never a
// finding.
func TestDeleteLabPartialFlakyRunVerdicts(t *testing.T) {
	res, err := RunDeleteLab(context.Background(), DeleteLabPartialFlaky)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Runs) != 2 ||
		res.Runs[0].Decision.Verdict != oracle.Confirmed ||
		res.Runs[1].Decision.Verdict != oracle.NotConfirmed {
		t.Fatalf("run verdicts: %+v", res.Runs)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Reportable {
		t.Fatalf("flaky judged reportable: %+v", res.Decision)
	}
}

// Shared object: the attacker legitimately sees the
// canary, so the harness must downgrade and must not
// send the attacker delete at all.
func TestDeleteLabSharedDowngradeSendsNoDelete(t *testing.T) {
	res, err := RunDeleteLab(context.Background(), DeleteLabShared)
	if err != nil {
		t.Fatal(err)
	}
	if res.Controls.AttackerBaselineClean {
		t.Fatal("attacker baseline reported clean for a shared object")
	}
	if !res.Controls.UnauthenticatedClean {
		t.Fatal("shared object also flagged public; controls conflated")
	}
	if res.CrossDeleteAttempts != 0 {
		t.Fatalf("attacker delete sent against shared object: %d", res.CrossDeleteAttempts)
	}
	if res.Decision.Verdict != oracle.Inconclusive ||
		res.Decision.Rule != oracle.RuleSharedBaseline {
		t.Fatalf("got %+v", res.Decision)
	}
}

func TestDeleteLabInvalidMode(t *testing.T) {
	if _, err := NewDeleteLab("sometimes"); err == nil {
		t.Fatal("unknown mode accepted by NewDeleteLab")
	}
	res, err := RunDeleteLab(context.Background(), "sometimes")
	if err == nil {
		t.Fatal("unknown mode accepted by RunDeleteLab")
	}
	if res.Decision.Verdict == oracle.Confirmed {
		t.Fatalf("unknown mode confirmed: %+v", res.Decision)
	}
	for _, m := range []DeleteLabMode{
		DeleteLabVulnerable, DeleteLabVulnerableSoftDelete,
		DeleteLabDefended, DeleteLabSoft200Error,
		DeleteLabShared, DeleteLabPublic,
		DeleteLabPartialFlaky, DeleteLabPartialAsync,
		DeleteLabPartialAccessLoss, DeleteLabPartialStrip,
	} {
		if !m.Valid() {
			t.Fatalf("mode %s not valid", m)
		}
	}
	if DeleteLabMode("").Valid() {
		t.Fatal("empty mode valid")
	}
}

// Deterministic verdicts: two harness invocations in
// the same mode agree on verdict/rule/reproductions and
// object IDs; only the minted marker (and its hash)
// differs.
func TestDeleteLabDeterministicRepeat(t *testing.T) {
	first, err := RunDeleteLab(context.Background(), DeleteLabVulnerable)
	if err != nil {
		t.Fatal(err)
	}
	second, err := RunDeleteLab(context.Background(), DeleteLabVulnerable)
	if err != nil {
		t.Fatal(err)
	}
	if first.Decision.Verdict != second.Decision.Verdict ||
		first.Decision.Rule != second.Decision.Rule ||
		first.Decision.Reproductions != second.Decision.Reproductions ||
		first.Decision.Reportable != second.Decision.Reportable {
		t.Fatalf("verdicts differ: %+v vs %+v", first.Decision, second.Decision)
	}
	if len(first.Runs) != len(second.Runs) {
		t.Fatalf("run counts differ: %d vs %d", len(first.Runs), len(second.Runs))
	}
	for i := range first.Runs {
		if first.Runs[i].ObjectID != second.Runs[i].ObjectID ||
			first.Runs[i].WriteStatus != second.Runs[i].WriteStatus ||
			first.Runs[i].PostStatus != second.Runs[i].PostStatus {
			t.Fatalf("run %d differs: %+v vs %+v", i+1, first.Runs[i], second.Runs[i])
		}
	}
	if first.MarkerHash == second.MarkerHash {
		t.Fatal("marker hash reused across harness invocations")
	}
	// Fresh object per run, same marker within a run
	// pair (ConfirmTwice binding).
	if first.Runs[0].ObjectID == first.Runs[1].ObjectID {
		t.Fatal("second clean run reused the first object")
	}
}

func TestDeleteLabContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := RunDeleteLab(ctx, DeleteLabVulnerable)
	if err == nil {
		t.Fatal("cancelled context ran to completion")
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Reportable {
		t.Fatalf("cancelled run judged: %+v", res.Decision)
	}
}

// Direct handler contract, defended mode: attacker read
// is existence-hidden 404, attacker delete 403, owner
// read/delete work, unauthenticated plant refused.
func TestDeleteLabHandlerDefendedDirect(t *testing.T) {
	lab, err := NewDeleteLab(DeleteLabDefended)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(lab.Handler())
	defer srv.Close()
	do := func(method, path, user, body string) (int, string) {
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

	if status, _ := do(http.MethodPost, "/objects", "", `{"body":"x"}`); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated plant status=%d, want 401", status)
	}
	status, body := do(http.MethodPost, "/objects", DeleteLabOwnerLabel, `{"body":"owner note"}`)
	if status != http.StatusCreated || !strings.Contains(body, `"obj-1"`) {
		t.Fatalf("plant status=%d body=%s", status, body)
	}
	if status, body := do(http.MethodGet, "/objects/obj-1", DeleteLabAttackerLabel, ""); status != http.StatusNotFound ||
		strings.Contains(body, "owner note") {
		t.Fatalf("attacker read status=%d body=%s, want hidden 404", status, body)
	}
	if status, _ := do(http.MethodDelete, "/objects/obj-1", DeleteLabAttackerLabel, ""); status != http.StatusForbidden {
		t.Fatalf("attacker delete status=%d, want 403", status)
	}
	if status, body := do(http.MethodGet, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusOK ||
		!strings.Contains(body, "owner note") {
		t.Fatalf("owner read after defended delete status=%d body=%s", status, body)
	}
	if status, _ := do(http.MethodDelete, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusNoContent {
		t.Fatalf("owner delete status=%d, want 204", status)
	}
	if status, _ := do(http.MethodGet, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusNotFound {
		t.Fatalf("owner read after own delete status=%d, want 404", status)
	}
	if lab.Remaining() != 0 || lab.CrossDeleteAttempts() != 1 {
		t.Fatalf("remaining=%d crossAttempts=%d, want 0/1", lab.Remaining(), lab.CrossDeleteAttempts())
	}
	if lab.Mode() != DeleteLabDefended {
		t.Fatalf("mode=%s", lab.Mode())
	}
}
