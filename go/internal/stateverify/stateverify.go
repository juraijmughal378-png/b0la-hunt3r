// Package stateverify orchestrates write/delete BOLA
// detection via state verification: snapshot the canary
// object as owner A, replay a write as identity B,
// snapshot again as A, let the oracle judge pre vs post,
// then attempt restore/cleanup and verify it.
//
// Safety contract (non-negotiable):
//   - the engine must have been opted into state-changing
//     replay (AllowStateChanging / --allow-writes);
//     otherwise Run refuses before any traffic;
//   - write targets are canary objects only: Run refuses
//     unless the pre-state snapshot, read as the owner,
//     actually contains the registered canary marker —
//     real user data is never a write target;
//   - scope allowlist is enforced by the replay engine
//     on every leg (snapshot, write, post, restore);
//   - restore is attempted whenever a restore exchange
//     is supplied and the object was altered/deleted,
//     and cleanup is verified by a final owner read;
//     cleanup failure is reported prominently, never
//     silently dropped (a leftover canary in a client
//     environment is a finding we introduced).
package stateverify

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// ErrWritesNotAllowed is returned when the engine was
// not opted into state-changing replay.
var ErrWritesNotAllowed = errors.New("write verification requires AllowStateChanging opt-in")

// ErrNotCanaryObject is returned when the pre-state does
// not prove the target is the owner's canary object.
var ErrNotCanaryObject = errors.New("write target is not a verified canary object; refusing")

// Input is one write-verification run.
type Input struct {
	Engine *replay.Engine
	Owner  models.Identity // identity A (canary owner)
	As     models.Identity // identity B (write replay)
	Marker string          // registered canary marker in the object
	// Read is the owner's recorded read of the canary
	// object, used for pre/post snapshots.
	Read models.Exchange
	// Write is the recorded write request (PUT/PATCH/
	// DELETE/state-transition POST) against the object.
	Write models.Exchange
	// Restore, when non-nil, is replayed as the owner
	// after an altered/deleted verdict to put the object
	// back (e.g. PUT of the original body, or recreate).
	Restore *models.Exchange
	// CleanupRead verifies cleanup; defaults to Read.
	// Cleanup succeeds when the final owner read shows
	// the marker present again (restored) — or, when no
	// Restore was supplied and the object was deleted,
	// when the marker is confirmed gone (nothing left
	// behind). Anything else is a cleanup failure.
}

// Result is the full run record for evidence packs.
type Result struct {
	Decision         oracle.Decision
	Pre              oracle.Snapshot
	Post             oracle.Snapshot
	Write            replay.Result
	PreRead          replay.Result
	PostRead         replay.Result
	RestoreAttempted bool
	Restore          *replay.Result
	CleanupVerified  bool
	CleanupDetail    string
}

// Run executes one write-verification cycle.
func Run(ctx context.Context, in Input) (Result, error) {
	if in.Engine == nil {
		return Result{}, errors.New("stateverify: engine is required")
	}
	if !in.Engine.AllowsWrites() {
		return Result{}, ErrWritesNotAllowed
	}
	if !canary.Valid(in.Marker) {
		return Result{}, fmt.Errorf("%w: marker not well-formed", ErrNotCanaryObject)
	}
	if in.Owner.Label == "" || in.As.Label == "" || in.Owner.Label == in.As.Label {
		return Result{}, errors.New("stateverify: owner and accessed-as must be distinct named identities")
	}
	method := strings.ToUpper(strings.TrimSpace(in.Write.Method))
	switch method {
	case "PUT", "PATCH", "DELETE", "POST":
	default:
		return Result{}, fmt.Errorf("stateverify: write method %q is not a state-changing method", method)
	}

	// Pre-state as owner. The read exchange is labelled
	// with B so the engine's same-identity guard does not
	// fire; auth material comes from Owner regardless.
	preRead, err := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
	if err != nil {
		return Result{}, fmt.Errorf("pre-state snapshot: %w", err)
	}
	pre := oracle.SnapshotFrom(preRead, in.Marker)
	if !pre.Exists || !pre.MarkerPresent {
		return Result{}, fmt.Errorf("%w: owner pre-state status %d markerPresent=%v", ErrNotCanaryObject, pre.Status, pre.MarkerPresent)
	}
	// Stability control: a second owner read must show
	// the identical canonical state. If background
	// workers/cron mutate the object between reads, a
	// post-write change could be theirs, not B's —
	// refuse to judge rather than false-confirm.
	stabilityRead, err := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
	if err != nil {
		return Result{}, fmt.Errorf("pre-state stability snapshot: %w", err)
	}
	stability := oracle.SnapshotFrom(stabilityRead, in.Marker)
	if !stability.Exists || !stability.MarkerPresent || stability.ContentHash != pre.ContentHash {
		return Result{
			Decision: oracle.Decision{
				Verdict: oracle.Inconclusive, Rule: oracle.RuleStateAmbiguous,
				OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
				Reason: "canary object state is unstable between two owner reads (background mutation?); write proof would be ambiguous, no write sent",
			},
			Pre: pre, Post: stability, PreRead: preRead, PostRead: stabilityRead,
			CleanupVerified: true,
			CleanupDetail:   "no write sent; object untouched",
		}, nil
	}

	writeRes, err := in.Engine.Replay(ctx, relabel(in.Write, in.Owner.Label), in.As)
	if err != nil {
		return Result{}, fmt.Errorf("write replay: %w", err)
	}

	postRead, err := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
	if err != nil {
		return Result{}, fmt.Errorf("post-state snapshot: %w", err)
	}
	post := oracle.SnapshotFrom(postRead, in.Marker)

	decision := oracle.JudgeWrite(oracle.WriteInput{
		OwnerLabel: in.Owner.Label,
		AccessedAs: in.As.Label,
		Method:     method,
		Pre:        pre,
		Write:      writeRes,
		Post:       post,
	})

	res := Result{
		Decision: decision, Pre: pre, Post: post,
		Write: writeRes, PreRead: preRead, PostRead: postRead,
	}

	altered := decision.Verdict == oracle.Confirmed
	if altered && in.Restore != nil {
		res.RestoreAttempted = true
		restoreRes, rerr := in.Engine.Replay(ctx, relabel(*in.Restore, in.As.Label), in.Owner)
		if rerr != nil {
			res.CleanupDetail = "CLEANUP FAILED: restore replay refused: " + rerr.Error()
			return res, nil
		}
		res.Restore = &restoreRes
		finalRead, ferr := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
		if ferr != nil {
			res.CleanupDetail = "CLEANUP FAILED: cleanup verification read refused: " + ferr.Error()
			return res, nil
		}
		final := oracle.SnapshotFrom(finalRead, in.Marker)
		if final.Exists && final.MarkerPresent {
			res.CleanupVerified = true
			res.CleanupDetail = "canary object restored and marker verified present in owner read"
		} else {
			res.CleanupDetail = fmt.Sprintf("CLEANUP FAILED: after restore, owner read status %d markerPresent=%v — canary object may be left altered/deleted; manual cleanup required", final.Status, final.MarkerPresent)
		}
		return res, nil
	}

	if !altered {
		res.CleanupVerified = true
		res.CleanupDetail = "object unchanged; no cleanup needed"
		return res, nil
	}
	// Altered/deleted with no restore supplied: cleanup
	// is verified only when nothing is left behind
	// (object gone). An altered-but-present object is a
	// cleanup failure until the operator restores it.
	if !post.Exists {
		res.CleanupVerified = true
		res.CleanupDetail = "canary object deleted by the write under test; nothing left behind (re-plant before any second run)"
	} else {
		res.CleanupDetail = "CLEANUP FAILED: canary object left altered and no restore exchange was supplied; manual cleanup required"
	}
	return res, nil
}

// relabel returns ex with IdentityLabel set to label.
// Recorded exchanges carry no auth material, so the
// label only steers the engine's same-identity guard;
// the identity actually presented is always the one
// passed to Replay.
func relabel(ex models.Exchange, label string) models.Exchange {
	ex.IdentityLabel = label
	return ex
}
