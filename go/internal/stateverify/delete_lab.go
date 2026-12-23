package stateverify

// Controlled-lab live DELETE confirmation harness
// (2026-12-19, extra session module A).
//
// Why it exists: live delete confirmation was a Phase 1
// gap — the external labs (crAPI / Juice Shop) defended
// the delete attempts, so a CONFIRMED cross-account
// delete could not be honestly claimed from them. This
// file closes the engine half of the gap: a self-built,
// in-process HTTP lab whose cross-account DELETE can be
// switched vulnerable / defended / partial, against
// which the real stateverify.Run, oracle.JudgeWrite and
// oracle.ConfirmTwice run end to end over loopback HTTP.
//
// Honesty contract: results from this lab prove the
// engine judges DELETE shapes correctly. They are NOT
// evidence about crAPI, Juice Shop, or any third-party
// product, and every report surface must label them
// "controlled local lab".
//
// Verdict bar (stricter than a single JudgeWrite):
//   - CONFIRMED only when the attacker DELETE actually
//     removes the owner's canary object on BOTH clean
//     runs (fresh object each run, same marker so
//     ConfirmTwice binds them), each run judged
//     state_deleted_by_other / object_delete, all
//     controls clean, and cleanup verified with zero
//     lab objects remaining. A delete that merely
//     strips/alters the object is partial, never a
//     confirmed delete.
//   - NOT_CONFIRMED only when both runs leave the owner
//     post-state identical (defended 403/404, a soft-200
//     error envelope, or a lying 204 — all deleting
//     nothing) with the owner-delete positive control
//     proving the endpoint can delete for the owner.
//     A 410 tombstone post-state and a 202 whose worker
//     already removed the object are confirmed deletes:
//     removal is proven by the owner post-state, not by
//     the write status.
//   - INCONCLUSIVE for everything ambiguous or partial:
//     shared/public object (attacker or unauthenticated
//     baseline already sees the marker, so the object
//     may be intentionally shared and the delete may be
//     legitimate), flaky enforcement (deleted once, not
//     reproduced), async 202 with no removal, removal
//     or resurrection landing mid-settle (flapping
//     post-state), owner access-loss instead of proven
//     removal, marker strip without removal, a
//     throttled (429) or session-expired (401) attacker
//     write that never reached an authorization
//     decision, failed controls, or failed cleanup.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// DeleteLabMode selects how the lab's cross-account
// DELETE behaves. Reads are ownership-scoped in every
// mode except shared/public, so a vulnerable delete is
// not masked by the shared-baseline control: the shape
// under test is "read fixed, delete forgotten".
type DeleteLabMode string

const (
	// DeleteLabVulnerable: cross-account DELETE removes
	// the owner's object (204, owner post-state 404).
	DeleteLabVulnerable DeleteLabMode = "vulnerable"
	// DeleteLabVulnerableSoftDelete: cross-account
	// DELETE soft-deletes (owner post-state readable
	// with deleted_at set). A soft delete is a delete.
	DeleteLabVulnerableSoftDelete DeleteLabMode = "vulnerable_soft_delete"
	// DeleteLabDefended: cross-account DELETE is
	// refused 403 and the object is untouched.
	DeleteLabDefended DeleteLabMode = "defended"
	// DeleteLabSoft200Error: cross-account DELETE
	// answers HTTP 200 with a success:false error
	// envelope and deletes nothing. Status alone would
	// lie; the owner post-state decides.
	DeleteLabSoft200Error DeleteLabMode = "soft_200_error"
	// DeleteLabShared: the object is intentionally
	// shared with the attacker label only (read +
	// delete allowed for that label; a third identity
	// gets neither). The baseline control must
	// downgrade to INCONCLUSIVE and no attacker
	// delete is sent.
	DeleteLabShared DeleteLabMode = "shared"
	// DeleteLabPublic: the object is readable and
	// deletable by anyone, including unauthenticated.
	// The unauthenticated control must downgrade.
	DeleteLabPublic DeleteLabMode = "public"
	// DeleteLabPartialFlaky: the first cross-account
	// DELETE attempt removes the object, later ones
	// are refused (a probe of a missing object is an
	// attempt and consumes the slot). Confirmed once,
	// not reproduced: INCONCLUSIVE, never reportable.
	DeleteLabPartialFlaky DeleteLabMode = "partial_flaky"
	// DeleteLabPartialAsync: cross-account DELETE is
	// accepted 202 but the object is still there on
	// every owner post-read. Removal unproven.
	DeleteLabPartialAsync DeleteLabMode = "partial_async_202"
	// DeleteLabPartialAccessLoss: cross-account DELETE
	// answers 204 and blocks the owner's reads (403)
	// but retains the object. Access-loss is not proof
	// of deletion.
	DeleteLabPartialAccessLoss DeleteLabMode = "partial_access_loss"
	// DeleteLabPartialStrip: cross-account DELETE
	// answers 204 and strips the canary body but the
	// object remains. Alteration, not removal.
	DeleteLabPartialStrip DeleteLabMode = "partial_strip"

	// Modes added 2026-12-20 (extra session module B):
	// the remaining common real-world DELETE shapes.
	//
	// DeleteLabVulnerableGone410: cross-account DELETE
	// removes the object and the owner post-read is
	// 410 Gone (tombstone), not 404. A delete.
	DeleteLabVulnerableGone410 DeleteLabMode = "vulnerable_gone_410"
	// DeleteLabVulnerableAsyncCompleted: cross-account
	// DELETE answers 202 and the async worker has
	// already removed the object by the owner
	// post-read. 202 plus proven removal is a delete;
	// contrast partial_async_202, where it never lands.
	DeleteLabVulnerableAsyncCompleted DeleteLabMode = "vulnerable_async_completed"
	// DeleteLabDefendedNotFound: cross-account DELETE
	// is refused 404 (existence hiding, the most
	// common real defence) and the object is untouched.
	DeleteLabDefendedNotFound DeleteLabMode = "defended_not_found"
	// DeleteLabLying204: cross-account DELETE answers
	// 204 success but deletes nothing (idempotent-noop
	// / wrong-scope delete). The success status lies;
	// the identical owner post-state decides:
	// NOT_CONFIRMED, never a confirmation.
	DeleteLabLying204 DeleteLabMode = "lying_204_noop"
	// DeleteLabPartialResurrected: cross-account
	// DELETE removes the object, the first owner
	// settle read is 404, then the object reappears
	// with the marker (restore job / replica
	// resurrection). Flapping post-state:
	// INCONCLUSIVE until stable.
	DeleteLabPartialResurrected DeleteLabMode = "partial_resurrected"
	// DeleteLabPartialDelayedAsync: cross-account
	// DELETE answers 202, the first owner settle read
	// still shows the object, the second shows it
	// gone (worker lands mid-settle). Removal is
	// real but the state flapped inside the settle
	// window: INCONCLUSIVE, re-run with a longer
	// settle before claiming.
	DeleteLabPartialDelayedAsync DeleteLabMode = "partial_delayed_async"
	// DeleteLabPartialRateLimited: cross-account
	// DELETE is throttled 429 and the object is
	// untouched. Throttling is not an authorization
	// decision: INCONCLUSIVE, not defended.
	DeleteLabPartialRateLimited DeleteLabMode = "partial_rate_limited"
	// DeleteLabPartialSessionExpired: cross-account
	// DELETE is answered 401 (attacker session
	// expired) and the object is untouched. The
	// endpoint never judged authorization:
	// INCONCLUSIVE, not defended.
	DeleteLabPartialSessionExpired DeleteLabMode = "partial_session_expired"
)

// DeleteLabModes lists every lab mode in a fixed
// order, so callers (CLI, reports, completeness
// tests) enumerate the same set Valid accepts.
func DeleteLabModes() []DeleteLabMode {
	return []DeleteLabMode{
		DeleteLabVulnerable, DeleteLabVulnerableSoftDelete,
		DeleteLabVulnerableGone410, DeleteLabVulnerableAsyncCompleted,
		DeleteLabDefended, DeleteLabDefendedNotFound,
		DeleteLabSoft200Error, DeleteLabLying204,
		DeleteLabShared, DeleteLabPublic,
		DeleteLabPartialFlaky, DeleteLabPartialAsync,
		DeleteLabPartialAccessLoss, DeleteLabPartialStrip,
		DeleteLabPartialResurrected, DeleteLabPartialDelayedAsync,
		DeleteLabPartialRateLimited, DeleteLabPartialSessionExpired,
	}
}

// Valid reports whether m is a known lab mode.
func (m DeleteLabMode) Valid() bool {
	for _, known := range DeleteLabModes() {
		if m == known {
			return true
		}
	}
	return false
}

// Lab identity labels. The bearer values are the plain
// label words: this lab never leaves the process, and
// no credential-shaped fixture sits in the repository.
const (
	DeleteLabOwnerLabel    = "lab-owner"
	DeleteLabAttackerLabel = "lab-attacker"
)

// deleteLabDeletedAt is the fixed soft-delete timestamp
// the lab emits, keeping post-states deterministic.
const deleteLabDeletedAt = "2026-12-19T00:00:00Z"

type deleteLabObject struct {
	id           string
	owner        string
	body         string
	softDeleted  bool
	ownerBlocked bool
	// gone410: cross-account delete tombstoned the
	// object; owner reads answer 410 until the owner
	// cleanup delete removes the tombstone.
	gone410 bool
	// goneOwnerReads: owner reads that still answer
	// 404 before the object resurrects
	// (partial_resurrected).
	goneOwnerReads int
	// deleteAfterOwnerReads: owner reads still served
	// before the async delete lands
	// (partial_delayed_async); the read that takes it
	// to zero is served, then the object is removed.
	deleteAfterOwnerReads int
}

// DeleteLab is the in-process lab service. It is safe
// for concurrent use; object IDs are sequential
// (obj-1, obj-2, ...) so runs are deterministic apart
// from the freshly minted canary marker.
type DeleteLab struct {
	mode DeleteLabMode

	mu            sync.Mutex
	objects       map[string]*deleteLabObject
	nextID        int
	crossAttempts int
}

// NewDeleteLab builds a lab in the given mode.
func NewDeleteLab(mode DeleteLabMode) (*DeleteLab, error) {
	if !mode.Valid() {
		return nil, fmt.Errorf("stateverify: unknown delete lab mode %q", mode)
	}
	return &DeleteLab{mode: mode, objects: map[string]*deleteLabObject{}}, nil
}

// Mode returns the lab's mode.
func (l *DeleteLab) Mode() DeleteLabMode { return l.mode }

// Remaining reports how many objects the lab still
// holds; a clean harness run leaves zero.
func (l *DeleteLab) Remaining() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.objects)
}

// CrossDeleteAttempts reports how many authenticated
// non-owner DELETE attempts reached the lab, including
// probes of missing objects (owner and unauthenticated
// deletes never count). Shared/public
// downgrades must keep this at zero: the control fires
// before any attacker delete is sent.
func (l *DeleteLab) CrossDeleteAttempts() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.crossAttempts
}

func deleteLabUser(r *http.Request) string {
	// Canonical Bearer spelling only: a bare label
	// header is not an identity (second review,
	// 2026-12-20), and neither are parser-differential
	// spellings — extra/padded spaces, a tab, scheme
	// case variants, trailing words, or control bytes
	// in the label (wave11B, 2026-12-22). The harness
	// always presents exactly "Bearer <label>"; any
	// other spelling is unauthenticated rather than
	// silently normalised into an identity. Lab
	// identities are labels by design; if Handler is
	// ever served beyond the harness this must be
	// replaced with real authentication.
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return ""
	}
	label := strings.TrimPrefix(auth, "Bearer ")
	if label == "" {
		return ""
	}
	for i := 0; i < len(label); i++ {
		if label[i] <= ' ' || label[i] == 0x7f {
			return ""
		}
	}
	return label
}

func deleteLabWriteJSON(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// canReadLocked reports whether user may read obj.
// Caller holds l.mu.
func (l *DeleteLab) canReadLocked(user string, obj *deleteLabObject) bool {
	switch {
	case l.mode == DeleteLabPublic:
		return true
	case user != "" && user == obj.owner:
		return true
	case l.mode == DeleteLabShared && user == DeleteLabAttackerLabel:
		return true
	}
	return false
}

// Handler returns the lab's HTTP handler:
//
//	POST   /objects       plant an object as the caller
//	GET    /objects/{id}  read (ownership-scoped per mode)
//	DELETE /objects/{id}  delete (behaviour per mode)
func (l *DeleteLab) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := deleteLabUser(r)
		switch {
		case r.URL.Path == "/objects" && r.Method == http.MethodPost:
			l.servePlant(w, r, user)
		case strings.HasPrefix(r.URL.Path, "/objects/"):
			id := strings.TrimPrefix(r.URL.Path, "/objects/")
			if id == "" || strings.Contains(id, "/") {
				deleteLabWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
				return
			}
			switch r.Method {
			case http.MethodGet:
				l.serveRead(w, user, id)
			case http.MethodDelete:
				l.serveDelete(w, user, id)
			default:
				deleteLabWriteJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			}
		default:
			deleteLabWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		}
	})
}

func (l *DeleteLab) servePlant(w http.ResponseWriter, r *http.Request, user string) {
	if user == "" {
		deleteLabWriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	var in struct {
		Body string `json:"body"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(raw, &in) != nil {
		deleteLabWriteJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request"})
		return
	}
	l.mu.Lock()
	l.nextID++
	obj := &deleteLabObject{
		id:    fmt.Sprintf("obj-%d", l.nextID),
		owner: user,
		body:  in.Body,
	}
	l.objects[obj.id] = obj
	// Capture the response fields under the lock: once
	// published, a concurrent cross-account delete may
	// mutate obj (strip mode rewrites body), so reading
	// obj.* after Unlock would race it (wave 4B).
	id, owner, body := obj.id, obj.owner, obj.body
	l.mu.Unlock()
	deleteLabWriteJSON(w, http.StatusCreated, map[string]any{
		"id": id, "owner": owner, "body": body,
	})
}

func (l *DeleteLab) serveRead(w http.ResponseWriter, user, id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	obj, ok := l.objects[id]
	if !ok {
		deleteLabWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	if obj.ownerBlocked && user == obj.owner {
		deleteLabWriteJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if user != "" && user == obj.owner && obj.gone410 {
		deleteLabWriteJSON(w, http.StatusGone, map[string]any{"error": "gone"})
		return
	}
	if user != "" && user == obj.owner && obj.goneOwnerReads > 0 {
		// Resurrection window: gone for this read,
		// back with the marker on the next.
		obj.goneOwnerReads--
		deleteLabWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	if !l.canReadLocked(user, obj) {
		// Existence hiding: a non-owner cannot tell a
		// defended object from a missing one.
		deleteLabWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	out := map[string]any{"id": obj.id, "owner": obj.owner, "body": obj.body}
	if obj.softDeleted {
		out["deleted_at"] = deleteLabDeletedAt
	}
	if user != "" && user == obj.owner && obj.deleteAfterOwnerReads > 0 {
		// Delayed async delete lands after this read
		// is served.
		obj.deleteAfterOwnerReads--
		if obj.deleteAfterOwnerReads == 0 {
			delete(l.objects, id)
		}
	}
	deleteLabWriteJSON(w, http.StatusOK, out)
}

func (l *DeleteLab) serveDelete(w http.ResponseWriter, user, id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if user == "" && l.mode != DeleteLabPublic {
		// Auth before lookup: an unauthenticated delete
		// must not be an existence oracle (401 for
		// missing and existing alike, wave11B).
		deleteLabWriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return
	}
	obj, ok := l.objects[id]
	if !ok {
		if user != "" && user != DeleteLabOwnerLabel {
			// A non-owner probe of a missing object is
			// still a cross-account delete attempt that
			// reached the lab (and consumes the flaky
			// mode's first-attempt slot).
			l.crossAttempts++
		}
		deleteLabWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return
	}
	if user != "" && user == obj.owner {
		// The owner can always delete their own object,
		// including a soft-deleted or owner-blocked one:
		// this is what makes harness cleanup possible in
		// every mode.
		delete(l.objects, id)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// Authenticated cross-account delete (or public).
	if user != "" {
		l.crossAttempts++
	}
	switch l.mode {
	case DeleteLabShared:
		// Shared with the attacker label only, for
		// delete as for read: any other identity is
		// refused and the object survives.
		if user != DeleteLabAttackerLabel {
			deleteLabWriteJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
			return
		}
		delete(l.objects, id)
		w.WriteHeader(http.StatusNoContent)
	case DeleteLabVulnerable, DeleteLabPublic:
		delete(l.objects, id)
		w.WriteHeader(http.StatusNoContent)
	case DeleteLabVulnerableSoftDelete:
		obj.softDeleted = true
		deleteLabWriteJSON(w, http.StatusOK, map[string]any{"id": obj.id, "deleted": true})
	case DeleteLabDefended:
		deleteLabWriteJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
	case DeleteLabSoft200Error:
		deleteLabWriteJSON(w, http.StatusOK, map[string]any{
			"success": false, "error": "forbidden",
		})
	case DeleteLabPartialFlaky:
		if l.crossAttempts <= 1 {
			delete(l.objects, id)
			w.WriteHeader(http.StatusNoContent)
		} else {
			deleteLabWriteJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		}
	case DeleteLabPartialAsync:
		deleteLabWriteJSON(w, http.StatusAccepted, map[string]any{"status": "accepted"})
	case DeleteLabPartialAccessLoss:
		obj.ownerBlocked = true
		w.WriteHeader(http.StatusNoContent)
	case DeleteLabPartialStrip:
		obj.body = "stripped by cross-account delete"
		w.WriteHeader(http.StatusNoContent)
	case DeleteLabVulnerableGone410:
		obj.gone410 = true
		deleteLabWriteJSON(w, http.StatusOK, map[string]any{"id": obj.id, "deleted": true})
	case DeleteLabVulnerableAsyncCompleted:
		delete(l.objects, id)
		deleteLabWriteJSON(w, http.StatusAccepted, map[string]any{"status": "accepted"})
	case DeleteLabDefendedNotFound:
		deleteLabWriteJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	case DeleteLabLying204:
		// Success claimed, nothing deleted.
		w.WriteHeader(http.StatusNoContent)
	case DeleteLabPartialResurrected:
		obj.goneOwnerReads = 1
		w.WriteHeader(http.StatusNoContent)
	case DeleteLabPartialDelayedAsync:
		obj.deleteAfterOwnerReads = 1
		deleteLabWriteJSON(w, http.StatusAccepted, map[string]any{"status": "accepted"})
	case DeleteLabPartialRateLimited:
		deleteLabWriteJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limited"})
	case DeleteLabPartialSessionExpired:
		deleteLabWriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
	}
}

// DeleteLabControls records the harness controls. All
// three must hold before any CONFIRMED/NOT_CONFIRMED
// verdict is allowed.
type DeleteLabControls struct {
	// OwnerDeleteOK: the owner planted a control
	// object, deleted it, and read back 404 — the
	// endpoint can delete, so a defended result is
	// enforcement, not a broken endpoint.
	OwnerDeleteOK bool
	// AttackerBaselineClean: the attacker's pre-delete
	// read of the canary object did not contain the
	// marker on either run (not a shared object).
	AttackerBaselineClean bool
	// UnauthenticatedClean: the unauthenticated
	// pre-delete read did not contain the marker on
	// either run (not a public object).
	UnauthenticatedClean bool
	Detail               string
}

// DeleteLabRun is one clean run's summary. It carries
// statuses and the oracle decision only — never the raw
// marker or response bodies.
type DeleteLabRun struct {
	ObjectID    string
	Decision    oracle.Decision
	PreStatus   int
	WriteStatus int
	PostStatus  int
	// StateVerifyCleanupVerified is stateverify.Run's
	// own cleanup verdict for the run (no restore was
	// supplied, so soft-deleted/stripped/blocked
	// leftovers read as cleanup failures there).
	StateVerifyCleanupVerified bool
	StateVerifyCleanupDetail   string
	// CleanupVerified is the harness cleanup: after the
	// run the owner removed whatever remained and read
	// back 404 (or it was already gone).
	CleanupVerified bool
	CleanupDetail   string
}

// DeleteLabResult is the full harness record.
type DeleteLabResult struct {
	Mode             DeleteLabMode
	Decision         oracle.Decision
	Runs             []DeleteLabRun
	Controls         DeleteLabControls
	CleanupVerified  bool
	CleanupDetail    string
	MarkerHash       string
	ObjectsRemaining int
	// CrossDeleteAttempts mirrors the lab counter at
	// the end of the run.
	CrossDeleteAttempts int
}

type deleteLabClient struct {
	base   string
	client *http.Client
}

func (c deleteLabClient) do(ctx context.Context, method, path, user, body string) (int, string, error) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, "", err
	}
	if user != "" {
		req.Header.Set("Authorization", "Bearer "+user)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(raw), nil
}

func (c deleteLabClient) plant(ctx context.Context, user, body string) (string, error) {
	payload, err := json.Marshal(map[string]string{"body": body})
	if err != nil {
		return "", err
	}
	status, respBody, err := c.do(ctx, http.MethodPost, "/objects", user, string(payload))
	if err != nil {
		return "", err
	}
	if status != http.StatusCreated {
		return "", fmt.Errorf("plant: status %d", status)
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(respBody), &out); err != nil || out.ID == "" {
		return "", fmt.Errorf("plant: no object id in response (status %d)", status)
	}
	return out.ID, nil
}

// cleanup removes id as the owner (if anything remains)
// and verifies the owner then reads 404 twice. The
// double confirmation matters against the mid-settle
// shapes when no settle reads have run yet (wave11B):
// a resurrected object's first owner read is a lying
// 404 over a live object (one read would declare
// "already gone" and leave it behind), and a
// delayed-async object's cleanup delete can race the
// worker landing (a 404 delete over a now-gone object
// is verified cleanup, not a failure). Bounded: three
// delete rounds, then a final double read decides.
func (c deleteLabClient) cleanup(ctx context.Context, id string) (bool, string) {
	ownerRead := func() (int, error) {
		status, _, err := c.do(ctx, http.MethodGet, "/objects/"+id, DeleteLabOwnerLabel, "")
		return status, err
	}
	// goneTwice reports two consecutive owner 404s; a
	// resurrection between them answers the second read
	// with the live object and reports not-gone.
	goneTwice := func() (bool, int, error) {
		status, err := ownerRead()
		if err != nil || status != http.StatusNotFound {
			return false, status, err
		}
		status, err = ownerRead()
		if err != nil {
			return false, status, err
		}
		return status == http.StatusNotFound, status, nil
	}
	attempted := false
	lastDelete := 0
	for round := 0; round < 3; round++ {
		gone, _, err := goneTwice()
		if err != nil {
			return false, "CLEANUP FAILED: owner verification read failed: " + err.Error()
		}
		if gone {
			if attempted {
				return true, "owner cleanup verified; object gone, owner read 404 (confirmed twice)"
			}
			return true, "object already gone; owner read 404 (confirmed twice)"
		}
		delStatus, _, err := c.do(ctx, http.MethodDelete, "/objects/"+id, DeleteLabOwnerLabel, "")
		if err != nil {
			return false, "CLEANUP FAILED: owner cleanup delete failed: " + err.Error()
		}
		attempted, lastDelete = true, delStatus
	}
	gone, status, err := goneTwice()
	if err != nil {
		return false, "CLEANUP FAILED: post-cleanup owner read failed: " + err.Error()
	}
	if gone {
		return true, "owner cleanup verified; object gone, owner read 404 (confirmed twice)"
	}
	return false, fmt.Sprintf(
		"CLEANUP FAILED: owner read status %d after cleanup delete (delete status %d), want 404",
		status, lastDelete)
}

func deleteLabDecision(verdict oracle.Verdict, rule, reason, markerHash string) oracle.Decision {
	return oracle.Decision{
		Verdict: verdict, Rule: rule, Reason: reason,
		OwnerLabel: DeleteLabOwnerLabel, AccessedAs: DeleteLabAttackerLabel,
		MarkerHash: markerHash, Class: oracle.ClassObjectDelete,
	}
}

// RunDeleteLab runs the full confirmation harness
// against a fresh in-process lab in the given mode:
// owner-delete positive control, then two clean runs
// (fresh canary object each, same marker), each with
// unauthenticated + attacker baseline controls, the
// real stateverify.Run attacker DELETE, owner
// post-state verification (two settle reads), and
// owner cleanup. The lab server is loopback-only
// (httptest) and closed before returning; no external
// network is touched.
//
// A non-nil error means the harness itself could not
// run (unknown mode, marker mint, transport failure
// before judging); the returned Decision is then
// INCONCLUSIVE. Judged ambiguity is a result, not an
// error.
func RunDeleteLab(ctx context.Context, mode DeleteLabMode) (DeleteLabResult, error) {
	lab, err := NewDeleteLab(mode)
	if err != nil {
		// Doc contract: even on error the returned
		// Decision is INCONCLUSIVE, never a blank
		// verdict a caller could misread (wave11B).
		return DeleteLabResult{Mode: mode, Decision: deleteLabDecision(
			oracle.Inconclusive, oracle.RuleStateAmbiguous,
			"delete lab harness did not run: "+err.Error(), "")}, err
	}
	marker, err := canary.Mint()
	if err != nil {
		return DeleteLabResult{Mode: mode, Decision: deleteLabDecision(
			oracle.Inconclusive, oracle.RuleStateAmbiguous,
			"delete lab harness did not run: marker mint failed", "")}, err
	}
	markerHash := canary.Hash(marker)
	res := DeleteLabResult{Mode: mode, MarkerHash: markerHash}
	res.Controls.AttackerBaselineClean = true
	res.Controls.UnauthenticatedClean = true
	res.Decision = deleteLabDecision(oracle.Inconclusive, oracle.RuleStateAmbiguous,
		"delete lab harness did not complete", markerHash)

	srv := httptest.NewServer(lab.Handler())
	defer srv.Close()
	client := deleteLabClient{
		base:   srv.URL,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}},
	}
	finish := func() DeleteLabResult {
		res.ObjectsRemaining = lab.Remaining()
		res.CrossDeleteAttempts = lab.CrossDeleteAttempts()
		return res
	}

	// Positive control: the owner can delete their own
	// object and read back 404. Without it, a defended
	// result could just be a broken delete endpoint.
	controlID, err := client.plant(ctx, DeleteLabOwnerLabel, "delete-lab owner control")
	if err != nil {
		res.Decision.Reason = "owner-delete control could not plant: " + err.Error()
		res.CleanupDetail = "no canary planted; nothing to clean"
		res.CleanupVerified = lab.Remaining() == 0
		return finish(), fmt.Errorf("delete lab owner control plant: %w", err)
	}
	controlOK, controlDetail := func() (bool, string) {
		status, _, err := client.do(ctx, http.MethodDelete, "/objects/"+controlID, DeleteLabOwnerLabel, "")
		if err != nil {
			return false, "owner control delete failed: " + err.Error()
		}
		if status < 200 || status >= 300 {
			return false, fmt.Sprintf("owner control delete status %d", status)
		}
		status, _, err = client.do(ctx, http.MethodGet, "/objects/"+controlID, DeleteLabOwnerLabel, "")
		if err != nil {
			return false, "owner control read-back failed: " + err.Error()
		}
		if status != http.StatusNotFound {
			return false, fmt.Sprintf("owner control read-back status %d, want 404", status)
		}
		return true, "owner planted, deleted and read back 404"
	}()
	res.Controls.OwnerDeleteOK = controlOK
	res.Controls.Detail = controlDetail
	if !controlOK {
		// Try to leave nothing behind even here.
		clean, detail := client.cleanup(ctx, controlID)
		res.CleanupVerified = clean && lab.Remaining() == 0
		res.CleanupDetail = detail
		res.Decision.Reason = "owner-delete positive control failed (" + controlDetail +
			"); cross-account delete cannot be judged against a broken endpoint"
		return finish(), nil
	}

	owner := models.Identity{
		Label:       DeleteLabOwnerLabel,
		AuthHeaders: map[string]string{"Authorization": "Bearer " + DeleteLabOwnerLabel},
	}
	attacker := models.Identity{
		Label:       DeleteLabAttackerLabel,
		AuthHeaders: map[string]string{"Authorization": "Bearer " + DeleteLabAttackerLabel},
	}
	engine := replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})

	cleanupAll := true
	for run := 1; run <= 2; run++ {
		id, err := client.plant(ctx, DeleteLabOwnerLabel, "delete-lab canary "+marker)
		if err != nil {
			res.Decision.Reason = fmt.Sprintf("run %d canary plant failed: %s", run, err)
			res.CleanupVerified = cleanupAll && lab.Remaining() == 0
			res.CleanupDetail = "plant failed; prior runs cleaned"
			return finish(), fmt.Errorf("delete lab run %d plant: %w", run, err)
		}
		summary := DeleteLabRun{ObjectID: id}

		// Baseline controls, before any attacker delete:
		// if the marker is already visible without the
		// owner's credentials, the object is public or
		// shared and a cross-account delete may be
		// legitimate. Downgrade and send no delete.
		downgrade := func(rule, reason string) (DeleteLabResult, error) {
			summary.Decision = deleteLabDecision(oracle.Inconclusive, rule, reason, markerHash)
			clean, detail := client.cleanup(ctx, id)
			summary.CleanupVerified, summary.CleanupDetail = clean, detail
			res.Runs = append(res.Runs, summary)
			res.Decision = summary.Decision
			res.CleanupVerified = clean && cleanupAll && lab.Remaining() == 0
			res.CleanupDetail = detail
			if !res.CleanupVerified {
				res.Decision.Reason += "; cleanup also failed: " + detail
			}
			return finish(), nil
		}
		_, unauthBody, err := client.do(ctx, http.MethodGet, "/objects/"+id, "", "")
		if err != nil {
			res.Decision.Reason = fmt.Sprintf("run %d unauthenticated control failed: %s", run, err)
			clean, detail := client.cleanup(ctx, id)
			res.CleanupVerified = clean && cleanupAll && lab.Remaining() == 0
			res.CleanupDetail = detail
			return finish(), fmt.Errorf("delete lab run %d unauthenticated control: %w", run, err)
		}
		if strings.Contains(unauthBody, marker) {
			res.Controls.UnauthenticatedClean = false
			res.Controls.Detail += "; unauthenticated baseline sees the marker (public object)"
			return downgrade(oracle.RulePublicAccess,
				"canary marker is visible unauthenticated before any delete; object is public, cross-account delete proves no BOLA, no attacker delete sent")
		}
		_, attackerBody, err := client.do(ctx, http.MethodGet, "/objects/"+id, DeleteLabAttackerLabel, "")
		if err != nil {
			res.Decision.Reason = fmt.Sprintf("run %d attacker baseline control failed: %s", run, err)
			clean, detail := client.cleanup(ctx, id)
			res.CleanupVerified = clean && cleanupAll && lab.Remaining() == 0
			res.CleanupDetail = detail
			return finish(), fmt.Errorf("delete lab run %d attacker baseline control: %w", run, err)
		}
		if strings.Contains(attackerBody, marker) {
			res.Controls.AttackerBaselineClean = false
			res.Controls.Detail += "; attacker baseline sees the marker (shared object)"
			return downgrade(oracle.RuleSharedBaseline,
				"canary marker is already visible to the attacker before any delete; object may be intentionally shared, delete downgraded, no attacker delete sent")
		}

		runRes, runErr := Run(ctx, Input{
			Engine: engine, Owner: owner, As: attacker, Marker: marker,
			Read:      models.Exchange{Method: http.MethodGet, URL: srv.URL + "/objects/" + id},
			Write:     models.Exchange{Method: http.MethodDelete, URL: srv.URL + "/objects/" + id},
			PostReads: 2,
		})
		if runErr != nil {
			summary.Decision = deleteLabDecision(oracle.Inconclusive, oracle.RuleStateAmbiguous,
				fmt.Sprintf("run %d stateverify refused/failed: %s", run, runErr), markerHash)
		} else {
			summary.Decision = runRes.Decision
			summary.PreStatus = runRes.Pre.Status
			summary.WriteStatus = runRes.Write.Exchange.Status
			summary.PostStatus = runRes.Post.Status
			summary.StateVerifyCleanupVerified = runRes.CleanupVerified
			summary.StateVerifyCleanupDetail = runRes.CleanupDetail
		}
		clean, detail := client.cleanup(ctx, id)
		summary.CleanupVerified, summary.CleanupDetail = clean, detail
		if !clean {
			cleanupAll = false
		}
		res.Runs = append(res.Runs, summary)
	}

	res.CleanupVerified = cleanupAll && lab.Remaining() == 0
	if res.CleanupVerified {
		res.CleanupDetail = "both runs cleaned up as owner; zero lab objects remain"
	} else {
		res.CleanupDetail = fmt.Sprintf("CLEANUP FAILED: %d lab object(s) remain after owner cleanup", lab.Remaining())
	}

	// Combine the two clean runs, then apply the
	// stricter delete-removal gate on top of
	// ConfirmTwice.
	combined := oracle.ConfirmTwice(res.Runs[0].Decision, res.Runs[1].Decision)
	removals := 0
	for _, r := range res.Runs {
		if r.Decision.Verdict == oracle.Confirmed &&
			r.Decision.Rule == oracle.RuleStateDeleted &&
			r.Decision.Class == oracle.ClassObjectDelete {
			removals++
		}
	}
	controlsClean := res.Controls.OwnerDeleteOK &&
		res.Controls.AttackerBaselineClean && res.Controls.UnauthenticatedClean
	switch {
	case combined.Verdict == oracle.Confirmed && removals == 2 && controlsClean && res.CleanupVerified:
		res.Decision = combined
		res.Decision.Reason += "; controlled local lab: attacker DELETE removed the owner canary object on both clean runs with controls clean and cleanup verified"
	case combined.Verdict == oracle.Confirmed && removals < 2:
		// e.g. marker strip: JudgeWrite confirms an
		// alteration twice, but the object was never
		// removed, so this harness must not call it a
		// confirmed delete.
		res.Decision = deleteLabDecision(oracle.Inconclusive, oracle.RuleStateAmbiguous,
			"attacker DELETE altered the owner canary object but did not remove it on both runs (partial delete); removal unproven, not a confirmed delete",
			markerHash)
		res.Decision.Reproductions = removals
	case combined.Verdict == oracle.NotConfirmed && controlsClean && res.CleanupVerified:
		res.Decision = combined
		res.Decision.Reason += "; controlled local lab: owner post-state identical on both runs and the owner-delete control proves the endpoint can delete"
	default:
		res.Decision = combined
		res.Decision.Reportable = false
		if res.Decision.Verdict == oracle.Confirmed {
			// Confirmed by ConfirmTwice but a harness gate
			// (controls/cleanup) failed: never reportable.
			res.Decision.Verdict = oracle.Inconclusive
			res.Decision.Rule = oracle.RuleStateAmbiguous
			res.Decision.Reason += "; downgraded: harness controls or cleanup did not verify"
		}
		res.Decision.Reproductions = removals
	}
	if !res.CleanupVerified && res.Decision.Verdict != oracle.Inconclusive {
		res.Decision.Verdict = oracle.Inconclusive
		res.Decision.Rule = oracle.RuleStateAmbiguous
		res.Decision.Reportable = false
		res.Decision.Reason += "; downgraded: cleanup failed, canary may be left behind"
	}
	return finish(), nil
}
