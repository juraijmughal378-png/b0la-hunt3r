package stateverify

// Wave11B (2026-12-22): delete-mode hardening. The
// harness verdicts were already pinned per mode; this
// wave pins the handler/client edges around them —
// repeat cross-deletes, third-party and unauthenticated
// deletes, canonical Bearer parsing, collection/id
// safety, and cleanup against the mid-settle shapes
// when no settle reads have consumed their windows.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

type wave11bClient struct {
	t   *testing.T
	srv *httptest.Server
}

func wave11bLab(t *testing.T, mode DeleteLabMode) (*DeleteLab, wave11bClient) {
	t.Helper()
	lab, err := NewDeleteLab(mode)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(lab.Handler())
	t.Cleanup(srv.Close)
	return lab, wave11bClient{t: t, srv: srv}
}

// do sends one request; user "" is unauthenticated,
// otherwise the canonical Bearer label is presented.
func (c wave11bClient) do(method, path, user, body string) (int, string) {
	c.t.Helper()
	auth := ""
	if user != "" {
		auth = "Bearer " + user
	}
	return c.doAuth(method, path, auth, body)
}

func (c wave11bClient) doAuth(method, path, auth, body string) (int, string) {
	c.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, c.srv.URL+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

func (c wave11bClient) plant() {
	c.t.Helper()
	if status, body := c.do(http.MethodPost, "/objects", DeleteLabOwnerLabel,
		`{"body":"canary note"}`); status != http.StatusCreated ||
		!strings.Contains(body, `"obj-1"`) {
		c.t.Fatalf("plant status=%d body=%s, want 201 obj-1", status, body)
	}
}

// The doc contract: a non-nil error still returns an
// INCONCLUSIVE decision. An unknown mode must not hand
// back a blank verdict a caller could misread.
func TestWave11BUnknownModeDecisionInconclusive(t *testing.T) {
	res, err := RunDeleteLab(context.Background(), "sometimes")
	if err == nil {
		t.Fatal("unknown mode accepted")
	}
	d := res.Decision
	if d.Verdict != oracle.Inconclusive || d.Rule != oracle.RuleStateAmbiguous ||
		d.Class != oracle.ClassObjectDelete || d.Reportable {
		t.Fatalf("unknown mode decision = %+v, want inconclusive/%s/%s",
			d, oracle.RuleStateAmbiguous, oracle.ClassObjectDelete)
	}
	if d.OwnerLabel != DeleteLabOwnerLabel || d.AccessedAs != DeleteLabAttackerLabel {
		t.Fatalf("unknown mode labels %q/%q", d.OwnerLabel, d.AccessedAs)
	}
	if len(res.Runs) != 0 || res.ObjectsRemaining != 0 || res.CrossDeleteAttempts != 0 {
		t.Fatalf("unknown mode ran traffic: %+v", res)
	}
}

// Cleanup without prior settle reads: a resurrected
// object's first owner read is a lying 404 (cleanup
// must not declare "already gone" over a live object),
// and a delayed-async object's cleanup delete races
// the worker landing (404 delete over a gone object
// is verified cleanup, not a failure).
func TestWave11BCleanupMidSettleShapesDirect(t *testing.T) {
	for _, mode := range []DeleteLabMode{
		DeleteLabPartialResurrected, DeleteLabPartialDelayedAsync,
	} {
		t.Run(string(mode), func(t *testing.T) {
			lab, c := wave11bLab(t, mode)
			c.plant()
			if status, _ := c.do(http.MethodDelete, "/objects/obj-1",
				DeleteLabAttackerLabel, ""); status != http.StatusNoContent &&
				status != http.StatusAccepted {
				t.Fatalf("attacker delete status=%d", status)
			}
			client := deleteLabClient{base: c.srv.URL, client: c.srv.Client()}
			ok, detail := client.cleanup(context.Background(), "obj-1")
			if !ok {
				t.Fatalf("cleanup failed: %s", detail)
			}
			if lab.Remaining() != 0 {
				t.Fatalf("cleanup verified but %d object(s) remain", lab.Remaining())
			}
		})
	}
}

// Shared means shared with the attacker label, for
// delete as well as read: a third authenticated
// identity gets neither, and the object survives it.
func TestWave11BSharedDeleteOnlyAttacker(t *testing.T) {
	lab, c := wave11bLab(t, DeleteLabShared)
	c.plant()
	if status, body := c.do(http.MethodGet, "/objects/obj-1", "lab-third", ""); status != http.StatusNotFound ||
		strings.Contains(body, "canary note") {
		t.Fatalf("third-party read status=%d body=%s, want hidden 404", status, body)
	}
	if status, _ := c.do(http.MethodDelete, "/objects/obj-1", "lab-third", ""); status != http.StatusForbidden {
		t.Fatalf("third-party delete status=%d, want 403", status)
	}
	if status, body := c.do(http.MethodGet, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusOK ||
		!strings.Contains(body, "canary note") {
		t.Fatalf("owner read after third-party delete status=%d body=%s", status, body)
	}
	if status, _ := c.do(http.MethodDelete, "/objects/obj-1", DeleteLabAttackerLabel, ""); status != http.StatusNoContent {
		t.Fatalf("attacker (shared-with) delete status=%d, want 204", status)
	}
	if lab.Remaining() != 0 || lab.CrossDeleteAttempts() != 2 {
		t.Fatalf("remaining=%d crossAttempts=%d, want 0/2",
			lab.Remaining(), lab.CrossDeleteAttempts())
	}
}

// Unauthenticated delete must not be an existence
// oracle: outside public mode, existing and missing
// objects both answer 401 and nothing is deleted.
func TestWave11BUnauthDeleteExistenceHiding(t *testing.T) {
	for _, mode := range DeleteLabModes() {
		if mode == DeleteLabPublic {
			continue
		}
		t.Run(string(mode), func(t *testing.T) {
			lab, c := wave11bLab(t, mode)
			c.plant()
			if status, _ := c.do(http.MethodDelete, "/objects/obj-1", "", ""); status != http.StatusUnauthorized {
				t.Fatalf("unauth delete existing status=%d, want 401", status)
			}
			if status, _ := c.do(http.MethodDelete, "/objects/obj-999", "", ""); status != http.StatusUnauthorized {
				t.Fatalf("unauth delete missing status=%d, want 401 (existence leak)", status)
			}
			if lab.Remaining() != 1 || lab.CrossDeleteAttempts() != 0 {
				t.Fatalf("remaining=%d crossAttempts=%d, want 1/0",
					lab.Remaining(), lab.CrossDeleteAttempts())
			}
		})
	}
	// Public is the one mode where unauthenticated
	// delete is the shape under test.
	lab, c := wave11bLab(t, DeleteLabPublic)
	c.plant()
	if status, _ := c.do(http.MethodDelete, "/objects/obj-999", "", ""); status != http.StatusNotFound {
		t.Fatalf("public unauth delete missing status=%d, want 404", status)
	}
	if status, _ := c.do(http.MethodDelete, "/objects/obj-1", "", ""); status != http.StatusNoContent {
		t.Fatalf("public unauth delete existing status=%d, want 204", status)
	}
	if lab.Remaining() != 0 {
		t.Fatalf("remaining=%d, want 0", lab.Remaining())
	}
}

// Only the canonical "Bearer <label>" spelling is an
// identity. Parser-differential spellings (extra
// spaces, tab, scheme case, trailing words) are
// unauthenticated, never silently the owner.
func TestWave11BStrictBearerParsing(t *testing.T) {
	for _, auth := range []string{
		"Bearer  lab-owner", "Bearer lab-owner ", " Bearer lab-owner",
		"bearer lab-owner", "BEARER lab-owner", "Bearer\tlab-owner",
		"Bearer lab-owner extra", "Bearer ", "Bearer", "lab-owner",
		"Basic lab-owner", "Bearer lab-owner\x00",
	} {
		req := httptest.NewRequest(http.MethodGet, "/objects/obj-1", nil)
		req.Header.Set("Authorization", auth)
		if got := deleteLabUser(req); got != "" {
			t.Errorf("deleteLabUser(%q) = %q, want unauthenticated", auth, got)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/objects/obj-1", nil)
	req.Header.Set("Authorization", "Bearer "+DeleteLabOwnerLabel)
	if got := deleteLabUser(req); got != DeleteLabOwnerLabel {
		t.Fatalf("canonical bearer = %q, want %q", got, DeleteLabOwnerLabel)
	}
	// Over HTTP, a double-space spelling cannot plant
	// as the owner either.
	lab, c := wave11bLab(t, DeleteLabDefended)
	if status, _ := c.doAuth(http.MethodPost, "/objects",
		"Bearer  "+DeleteLabOwnerLabel, `{"body":"x"}`); status != http.StatusUnauthorized {
		t.Fatalf("double-space plant status=%d, want 401", status)
	}
	if lab.Remaining() != 0 {
		t.Fatalf("remaining=%d, want 0", lab.Remaining())
	}
}

// CrossDeleteAttempts counts authenticated non-owner
// delete attempts that reached the lab, including
// probes of missing objects; owner and unauthenticated
// deletes never count. A missing-object probe is the
// flaky mode's first attempt, so the real delete after
// it is the refused second one.
func TestWave11BCrossAttemptsMissingObject(t *testing.T) {
	lab, c := wave11bLab(t, DeleteLabVulnerable)
	c.plant()
	steps := []struct {
		user, path string
		want       int
		attempts   int
	}{
		{DeleteLabAttackerLabel, "/objects/obj-999", 404, 1},
		{DeleteLabAttackerLabel, "/objects/obj-1", 204, 2},
		{DeleteLabAttackerLabel, "/objects/obj-1", 404, 3},
		{DeleteLabOwnerLabel, "/objects/obj-1", 404, 3},
		{"", "/objects/obj-1", 401, 3},
	}
	for _, s := range steps {
		if status, _ := c.do(http.MethodDelete, s.path, s.user, ""); status != s.want {
			t.Fatalf("delete %s as %q status=%d, want %d", s.path, s.user, status, s.want)
		}
		if lab.CrossDeleteAttempts() != s.attempts {
			t.Fatalf("after delete %s as %q attempts=%d, want %d",
				s.path, s.user, lab.CrossDeleteAttempts(), s.attempts)
		}
	}

	flaky, fc := wave11bLab(t, DeleteLabPartialFlaky)
	if status, _ := fc.do(http.MethodDelete, "/objects/obj-999",
		DeleteLabAttackerLabel, ""); status != http.StatusNotFound {
		t.Fatalf("flaky probe status=%d, want 404", status)
	}
	fc.plant()
	if status, _ := fc.do(http.MethodDelete, "/objects/obj-1",
		DeleteLabAttackerLabel, ""); status != http.StatusForbidden {
		t.Fatalf("flaky delete after probe status=%d, want 403 (probe was attempt one)", status)
	}
	if flaky.Remaining() != 1 {
		t.Fatalf("flaky remaining=%d, want 1", flaky.Remaining())
	}
}

// No collection surface: listing or bulk-deleting
// /objects is 404 for everyone and touches nothing,
// and object IDs are never reused after a delete (no
// ABA aliasing of a fresh canary onto a judged ID).
func TestWave11BCollectionAndIDReuse(t *testing.T) {
	lab, c := wave11bLab(t, DeleteLabVulnerable)
	c.plant()
	for _, user := range []string{DeleteLabOwnerLabel, DeleteLabAttackerLabel, ""} {
		if status, body := c.do(http.MethodGet, "/objects", user, ""); status != http.StatusNotFound ||
			strings.Contains(body, "canary note") {
			t.Fatalf("collection read as %q status=%d body=%s", user, status, body)
		}
		if status, _ := c.do(http.MethodDelete, "/objects", user, ""); status != http.StatusNotFound {
			t.Fatalf("collection delete as %q status=%d, want 404", user, status)
		}
	}
	if lab.Remaining() != 1 || lab.CrossDeleteAttempts() != 0 {
		t.Fatalf("collection traffic touched state: remaining=%d attempts=%d",
			lab.Remaining(), lab.CrossDeleteAttempts())
	}
	if status, _ := c.do(http.MethodDelete, "/objects/obj-1", DeleteLabOwnerLabel, ""); status != http.StatusNoContent {
		t.Fatalf("owner delete status=%d, want 204", status)
	}
	status, body := c.do(http.MethodPost, "/objects", DeleteLabOwnerLabel, `{"body":"second"}`)
	if status != http.StatusCreated || !strings.Contains(body, `"obj-2"`) {
		t.Fatalf("replant status=%d body=%s, want fresh obj-2", status, body)
	}
	// Encoded separators never alias onto an object.
	if status, _ := c.do(http.MethodDelete, "/objects/obj%2F2",
		DeleteLabAttackerLabel, ""); status != http.StatusNotFound {
		t.Fatalf("encoded-slash delete status=%d, want 404", status)
	}
	if lab.Remaining() != 1 {
		t.Fatalf("remaining=%d, want 1", lab.Remaining())
	}
}

// Repeat cross-delete in every mode: the second
// attempt's status, what remains, and the owner
// post-state are deterministic, both attempts count,
// the attacker pre-read leaks the body only in
// shared/public, and owner cleanup always empties
// the lab afterwards.
func TestWave11BRepeatCrossDeleteEveryMode(t *testing.T) {
	cases := []struct {
		mode       DeleteLabMode
		first      int
		second     int
		remaining  int
		ownerPost  int
		leaksToAtk bool
	}{
		{DeleteLabVulnerable, 204, 404, 0, 404, false},
		{DeleteLabVulnerableSoftDelete, 200, 200, 1, 200, false},
		{DeleteLabVulnerableGone410, 200, 200, 1, 410, false},
		{DeleteLabVulnerableAsyncCompleted, 202, 404, 0, 404, false},
		{DeleteLabDefended, 403, 403, 1, 200, false},
		{DeleteLabDefendedNotFound, 404, 404, 1, 200, false},
		{DeleteLabSoft200Error, 200, 200, 1, 200, false},
		{DeleteLabLying204, 204, 204, 1, 200, false},
		{DeleteLabShared, 204, 404, 0, 404, true},
		{DeleteLabPublic, 204, 404, 0, 404, true},
		// Flaky repeat on the same (now gone) object is
		// 404; the harness's 403 is the second run's
		// fresh object.
		{DeleteLabPartialFlaky, 204, 404, 0, 404, false},
		{DeleteLabPartialAsync, 202, 202, 1, 200, false},
		{DeleteLabPartialAccessLoss, 204, 204, 1, 403, false},
		{DeleteLabPartialStrip, 204, 204, 1, 200, false},
		// Mid-settle shapes re-arm on a repeat delete
		// with no owner read in between; ownerPost is
		// the first owner read after both deletes.
		{DeleteLabPartialResurrected, 204, 204, 1, 404, false},
		{DeleteLabPartialDelayedAsync, 202, 202, 1, 200, false},
		{DeleteLabPartialRateLimited, 429, 429, 1, 200, false},
		{DeleteLabPartialSessionExpired, 401, 401, 1, 200, false},
	}
	if len(cases) != len(DeleteLabModes()) {
		t.Fatalf("cases=%d modes=%d: every mode must be pinned",
			len(cases), len(DeleteLabModes()))
	}
	for _, tc := range cases {
		t.Run(string(tc.mode), func(t *testing.T) {
			lab, c := wave11bLab(t, tc.mode)
			c.plant()
			_, atkBody := c.do(http.MethodGet, "/objects/obj-1", DeleteLabAttackerLabel, "")
			if leaks := strings.Contains(atkBody, "canary note"); leaks != tc.leaksToAtk {
				t.Fatalf("attacker pre-read leaks=%v, want %v (body %s)",
					leaks, tc.leaksToAtk, atkBody)
			}
			if status, _ := c.do(http.MethodDelete, "/objects/obj-1",
				DeleteLabAttackerLabel, ""); status != tc.first {
				t.Fatalf("first cross-delete status=%d, want %d", status, tc.first)
			}
			if status, _ := c.do(http.MethodDelete, "/objects/obj-1",
				DeleteLabAttackerLabel, ""); status != tc.second {
				t.Fatalf("second cross-delete status=%d, want %d", status, tc.second)
			}
			if lab.CrossDeleteAttempts() != 2 {
				t.Fatalf("crossAttempts=%d, want 2", lab.CrossDeleteAttempts())
			}
			if lab.Remaining() != tc.remaining {
				t.Fatalf("remaining=%d, want %d", lab.Remaining(), tc.remaining)
			}
			if status, _ := c.do(http.MethodGet, "/objects/obj-1",
				DeleteLabOwnerLabel, ""); status != tc.ownerPost {
				t.Fatalf("owner post-read status=%d, want %d", status, tc.ownerPost)
			}
			// Owner cleanup empties every mode, whatever
			// state the cross-deletes left behind. The
			// resurrected/delayed windows may need the
			// read above plus this delete; a 404 delete
			// over an already-gone object is fine.
			c.do(http.MethodDelete, "/objects/obj-1", DeleteLabOwnerLabel, "")
			if lab.Remaining() != 0 {
				// Delayed-async: the owner read above was
				// served, then the worker landed; if the
				// object is somehow still here, one more
				// owner delete must finish it.
				c.do(http.MethodDelete, "/objects/obj-1", DeleteLabOwnerLabel, "")
			}
			if lab.Remaining() != 0 {
				t.Fatalf("owner cleanup left %d object(s)", lab.Remaining())
			}
		})
	}
}
