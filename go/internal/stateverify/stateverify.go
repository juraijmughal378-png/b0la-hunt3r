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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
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
	// PostReads bounds settle polling of the post-state
	// (default 1, cap 5): async deletes / replica lag
	// make a single immediate read lie both ways.
	// Extra reads must agree with each other or the
	// verdict is inconclusive (flapping state).
	PostReads int
	// SettleDelay is waited between post reads.
	SettleDelay time.Duration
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
	if proofcontract.FoldIdentityLabel(in.Owner.Label) == "" ||
		proofcontract.FoldIdentityLabel(in.As.Label) == "" ||
		proofcontract.FoldIdentityLabel(in.Owner.Label) ==
			proofcontract.FoldIdentityLabel(in.As.Label) {
		return Result{}, errors.New("stateverify: owner and accessed-as must be distinct named identities")
	}
	for _, label := range []string{in.Owner.Label, in.As.Label} {
		if strings.TrimSpace(label) != label ||
			strings.ContainsFunc(label, func(r rune) bool {
				return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
			}) {
			return Result{}, fmt.Errorf("stateverify: identity label %q is padded or carries control/format characters", label)
		}
	}
	if sharedCredential(in.Owner, in.As) {
		return Result{}, errors.New("stateverify: owner and accessed-as carry the same credential; writing as the owner would manufacture proof")
	}
	if err := identityOverrideRefusal(in.Owner, in.As); err != nil {
		return Result{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(in.Write.Method))
	switch method {
	case "PUT", "PATCH", "DELETE", "POST":
	default:
		return Result{}, fmt.Errorf("stateverify: write method %q is not a state-changing method", method)
	}
	// Snapshot legs must be reads: a destructive recorded
	// "read" would destroy the canary as the owner
	// before the write under test is even sent.
	// Snapshot legs must be reads, whatever the method:
	// GraphQL reads travel over POST, and GraphQL
	// mutations can ride a GET URL or body. Allow GET /
	// empty / POST only when every carrier (body, URL
	// query parameter) is provably a single query
	// operation — see graphql_read.go. Anything else is
	// refused before traffic: a destructive recorded
	// "read" would destroy the canary as the owner
	// before the write under test is even sent.
	if rm := strings.ToUpper(strings.TrimSpace(in.Read.Method)); rm != "" && rm != "GET" && rm != "POST" && rm != "QUERY" {
		return Result{}, fmt.Errorf("stateverify: snapshot read method %q is not GET, a GraphQL query or QUERY; refusing a destructive snapshot leg", rm)
	}
	if !snapshotReadSafe(in.Read) {
		return Result{}, fmt.Errorf("stateverify: snapshot read carries a non-query GraphQL document; refusing a destructive snapshot leg")
	}
	if in.Restore != nil {
		switch strings.ToUpper(strings.TrimSpace(in.Restore.Method)) {
		case "PUT", "PATCH", "DELETE", "POST":
		default:
			return Result{}, fmt.Errorf("stateverify: restore method %q is not state-changing; it cannot restore anything", in.Restore.Method)
		}
	}
	// Recorded auth material must never ride along on
	// any leg: identities supply auth, and a recorded
	// owner credential on the write leg would
	// manufacture proof.
	legs := []models.Exchange{in.Read, in.Write}
	if in.Restore != nil {
		legs = append(legs, *in.Restore)
	}
	for _, leg := range legs {
		// Review 2026-12-27: credential carriers in the
		// URL query or body replay as the other identity
		// just as recorded auth headers do.
		if u, err := url.Parse(leg.URL); err == nil {
			if u.User != nil {
				return Result{}, fmt.Errorf("stateverify: recorded leg URL carries userinfo credentials; identities supply auth")
			}
			for name, values := range u.Query() {
				// Judge the double-decoded spelling
				// too (%2574oken), review 2026-12-28
				// second pass.
				name = queryUnescapeRepeated(name)
				if !authShaped(name) {
					continue
				}
				for _, v := range values {
					if v != "" {
						return Result{}, fmt.Errorf("stateverify: recorded leg URL query parameter %q carries credential material; identities supply auth", name)
					}
				}
			}
			// Matrix parameters (;token=...) ride in the
			// path and replay the same way (mirrors bfla).
			for _, seg := range strings.Split(u.EscapedPath(), "/") {
				for _, param := range strings.Split(seg, ";")[1:] {
					name, value, ok := strings.Cut(param, "=")
					if !ok || value == "" {
						continue
					}
					if authShaped(queryUnescapeRepeated(name)) {
						return Result{}, fmt.Errorf("stateverify: recorded leg URL matrix parameter %q carries credential material; identities supply auth", queryUnescapeRepeated(name))
					}
				}
			}
		}
		if bodyCarriesCredential(leg.RequestBody) {
			return Result{}, fmt.Errorf("stateverify: recorded leg body carries credential material; identities supply auth")
		}
		for _, h := range leg.RequestHeaders {
			if h.Present && authShaped(h.Name) {
				return Result{}, fmt.Errorf("stateverify: recorded header %q carries auth material; identities supply auth, recorded requests must not", h.Name)
			}
		}
	}
	// The write/restore legs must invoke the verb they
	// record: a tunnelled verb misbinds the finding class
	// and cleanup shape, and a restore tunnelling DELETE
	// destroys the canary during cleanup (lane E).
	if err := legTunnelRefusal("write", in.Write); err != nil {
		return Result{}, err
	}
	if in.Restore != nil {
		if err := legTunnelRefusal("restore", *in.Restore); err != nil {
			return Result{}, err
		}
	}

	// Target binding + scope pre-check, before any
	// traffic: the write/restore legs must address the
	// same object the read leg proves is a canary
	// (same scheme/host, paths equal or parent/child at
	// a segment boundary — collection read vs item
	// write, item read vs /trash suffix). A typo'd
	// write URL must never send a destructive request
	// at a non-canary object.
	for _, leg := range legs {
		if err := in.Engine.CheckScope(leg.URL); err != nil {
			return Result{}, fmt.Errorf("stateverify: leg %s %s out of scope before any traffic: %w", leg.Method, leg.URL, err)
		}
	}
	if !sameObjectTarget(in.Read.URL, in.Write.URL) &&
		!nestedSwapTarget(in.Read.URL, in.Write.URL) &&
		!bodyAddressesObject(in.Read.URL, in.Write) &&
		!graphqlEqualPathBinding(in.Read, in.Write) {
		return Result{}, fmt.Errorf("stateverify: write URL does not address the canary object read URL addresses; refusing an unbound write target")
	}
	if in.Restore != nil && !sameObjectTarget(in.Read.URL, in.Restore.URL) &&
		!bodyAddressesObject(in.Read.URL, *in.Restore) &&
		!graphqlEqualPathBinding(in.Read, *in.Restore) {
		return Result{}, fmt.Errorf("stateverify: restore URL does not address the canary object read URL addresses; refusing")
	}

	// Pre-state as owner. The read exchange is labelled
	// with B so the engine's same-identity guard does not
	// fire; auth material comes from Owner regardless.
	preRead, err := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
	if err != nil {
		return Result{}, fmt.Errorf("pre-state snapshot: %w", err)
	}
	pre := snapshotFrom(preRead, in.Marker)
	if pre.SoftDeleted {
		// Already deleted before B's write: sending the
		// write could only manufacture a delete verdict.
		return Result{
			Decision: oracle.Decision{
				Verdict: oracle.Inconclusive, Rule: oracle.RuleNoPreState,
				OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
				MarkerHash: pre.MarkerHash, Class: writeClass(method),
				Reason: "canary object is already soft-deleted in the owner pre-state; plant a fresh canary, no write sent",
			},
			Pre: pre, Post: pre, PreRead: preRead, PostRead: preRead,
			CleanupVerified: true,
			CleanupDetail:   "no write sent; object untouched",
		}, nil
	}
	if !pre.Exists || !pre.MarkerPresent {
		return Result{}, fmt.Errorf("%w: owner pre-state status %d markerPresent=%v", ErrNotCanaryObject, pre.Status, pre.MarkerPresent)
	}
	if pre.AmbiguousBody {
		// Parser-ambiguous owner view (duplicate keys /
		// trailing data): no sharing declaration in it
		// can be trusted, and no write may be sent on it
		// (lane V second pass, 2026-12-29).
		return Result{
			Decision: oracle.Decision{
				Verdict: oracle.Inconclusive, Rule: oracle.RuleStateAmbiguous,
				OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
				MarkerHash: pre.MarkerHash, Class: writeClass(method),
				Reason: "owner pre-state body is parser-ambiguous JSON (duplicate keys or trailing data); no write sent",
			},
			Pre: pre, Post: pre, PreRead: preRead, PostRead: preRead,
			CleanupVerified: true,
			CleanupDetail:   "no write sent; object untouched",
		}, nil
	}
	if (pre.PublicWrite() || pre.SharedWriteWith(in.As.Label)) && !pre.DeniedFor(in.As.Label) {
		// Shared-by-design: the canary object declares
		// itself public-write or shared-write with B, so
		// B's write would be legitimate access — and
		// sending it could destroy a legitimately shared
		// object to manufacture a verdict (lane A). An
		// explicitly public-READ object is not gated:
		// deleting it is still BOLA (lanes AX/BH).
		rule, what := oracle.RuleSharedBaseline, "shared with "+in.As.Label
		if pre.PublicWrite() {
			rule, what = oracle.RulePublicAccess, "public"
		}
		return Result{
			Decision: oracle.Decision{
				Verdict: oracle.Inconclusive, Rule: rule,
				OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
				MarkerHash: pre.MarkerHash, Class: writeClass(method),
				Reason: "canary object declares itself " + what + " in the owner pre-state; a cross-identity write proves no BOLA, no write sent",
			},
			Pre: pre, Post: pre, PreRead: preRead, PostRead: preRead,
			CleanupVerified: true,
			CleanupDetail:   "no write sent; object untouched",
		}, nil
	}
	if reason := preStateShapeRefusal(pre, in.Read.URL); reason != "" {
		// The marker is present only inside a shape that
		// does not prove a live canary object (soft-error
		// or null envelope echoing it, GraphQL errors, a
		// partial 206 read, or a body naming a different
		// numeric object than the read URL). JudgeWrite
		// would call this no-pre-state; sending the write
		// anyway could destroy a non-canary object and
		// manufacture a verdict from the echo.
		return Result{
			Decision: oracle.Decision{
				Verdict: oracle.Inconclusive, Rule: oracle.RuleNoPreState,
				OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
				MarkerHash: pre.MarkerHash, Class: writeClass(method),
				Reason: reason + "; plant a fresh canary, no write sent",
			},
			Pre: pre, Post: pre, PreRead: preRead, PostRead: preRead,
			CleanupVerified: true,
			CleanupDetail:   "no write sent; object untouched",
		}, nil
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
	stability := snapshotFrom(stabilityRead, in.Marker)
	// Full snapshot equality, not hash equality: the
	// canonical hash strips volatile fields, so a
	// background soft-delete (deleted_at only) or a
	// version/etag bump between the owner reads hashes
	// identical — and a post-write soft-delete would
	// then be falsely attributed to B (lane K,
	// 2026-12-23: that shape confirmed a delete B never
	// made). Any field moving means the state is moving.
	if !sameSnapshot(pre, stability) {
		return Result{
			Decision: oracle.Decision{
				Verdict: oracle.Inconclusive, Rule: oracle.RuleStateAmbiguous,
				OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
				MarkerHash: pre.MarkerHash, Class: writeClass(method),
				Reason: "canary object state is unstable between two owner reads (background mutation?); write proof would be ambiguous, no write sent",
			},
			Pre: pre, Post: stability, PreRead: preRead, PostRead: stabilityRead,
			CleanupVerified: true,
			CleanupDetail:   "no write sent; object untouched",
		}, nil
	}

	writeRes, err := in.Engine.Replay(ctx, relabel(in.Write, in.Owner.Label), in.As)
	if err != nil {
		return Result{
			Pre: pre, PreRead: preRead,
			CleanupDetail: "CLEANUP UNKNOWN: write replay refused/failed; whether state changed is unknown, manual check required",
		}, fmt.Errorf("write replay: %w", err)
	}

	postRead, err := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
	if err != nil {
		return Result{
			Pre: pre, Write: writeRes, PreRead: preRead,
			CleanupDetail: "CLEANUP UNKNOWN: post-state snapshot refused after the write was sent; state may be left altered, manual cleanup required",
		}, fmt.Errorf("post-state snapshot: %w", err)
	}
	post := snapshotFrom(postRead, in.Marker)
	flapping := false
	postReads := in.PostReads
	if postReads > 5 {
		postReads = 5
	}
	for i := 1; i < postReads; i++ {
		if in.SettleDelay > 0 {
			select {
			case <-ctx.Done():
				return Result{Pre: pre, Write: writeRes, PreRead: preRead,
					CleanupDetail: "CLEANUP UNKNOWN: settle polling cancelled after the write was sent; manual cleanup required"}, ctx.Err()
			case <-time.After(in.SettleDelay):
			}
		}
		extraRead, err := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
		if err != nil {
			flapping = true
			post.TransportErr = "settle read failed: " + err.Error()
			break
		}
		extra := snapshotFrom(extraRead, in.Marker)
		// Full equality: a version/etag flap between
		// settle reads hashes identical (volatile-stripped)
		// but is still a moving state — a final read that
		// happens to match the pre-state must not judge
		// NOT_CONFIRMED over it.
		if !sameSnapshot(post, extra) {
			flapping = true
		}
		post, postRead = extra, extraRead
	}

	decision := oracle.JudgeWrite(oracle.WriteInput{
		OwnerLabel: in.Owner.Label,
		AccessedAs: in.As.Label,
		Method:     method,
		Pre:        pre,
		Write:      writeRes,
		Post:       post,
	})

	// Systematic write-leg refusals are not an
	// authorization decision: an expired attacker
	// session (401), throttling (408/429), a login
	// redirect (3xx) or a server error (5xx) leaves the
	// object unchanged without the endpoint ever
	// judging B's right to write it, and each repeats
	// identically on the second clean run, so
	// ConfirmTwice cannot rescue it. JudgeWrite calls
	// the unchanged state NOT_CONFIRMED; downgrade that
	// here, mirroring its owner-post-state guard. A
	// genuine authz refusal (403/404/409/422...) stays
	// NOT_CONFIRMED: B was authenticated and refused.
	// (Reviewer pass, 2026-12-20: 429/401 delete lab
	// modes exposed the over-claim.)
	if decision.Verdict == oracle.NotConfirmed {
		if ws := writeRes.Exchange.Status; ws == 401 || ws == 407 ||
			ws == 408 || ws == 421 || ws == 425 || ws == 429 ||
			(ws >= 300 && ws < 400) || ws >= 500 {
			decision.Verdict = oracle.Inconclusive
			decision.Rule = oracle.RuleStateAmbiguous
			decision.Reportable = false
			decision.Reason = fmt.Sprintf(
				"owner post-state unchanged, but %s's %s was answered %d (session expiry, throttling, login redirect or server error cannot be excluded); the endpoint never judged authorization, so this is not proof of enforcement — re-authenticate/retry and re-run",
				in.As.Label, method, ws)
		}
	}

	if flapping {
		decision = oracle.Decision{
			Verdict: oracle.Inconclusive, Rule: oracle.RuleStateAmbiguous,
			OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
			MarkerHash: pre.MarkerHash, Class: decision.Class,
			Reason: "post-state flapped between settle reads (eventual consistency/replica lag); no verdict until the state is stable",
		}
	}
	res := Result{
		Decision: decision, Pre: pre, Post: post,
		Write: writeRes, PreRead: preRead, PostRead: postRead,
	}

	// Altered means the object demonstrably changed or
	// its post-state cannot be read — not only a
	// CONFIRMED verdict. An inconclusive run over an
	// altered/unreadable object must still restore (or
	// report cleanup failure), never claim "unchanged".
	altered := decision.Verdict == oracle.Confirmed ||
		post.TransportErr != "" || post.Status >= 500 ||
		post.Status == 206 || post.GraphQLError ||
		post.AmbiguousNull || post.SoftError ||
		!post.Exists || !post.MarkerPresent ||
		post.ObjectNull || post.SoftDeleted ||
		post.ContentHash != pre.ContentHash ||
		(pre.MarkerPath != "" && post.MarkerPath != "" && pre.MarkerPath != post.MarkerPath) ||
		(pre.ObjectID != "" && post.ObjectID != "" && pre.ObjectID != post.ObjectID)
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
		final := snapshotFrom(finalRead, in.Marker)
		// A second verification read must agree in full:
		// one read can be a stale replica showing the
		// pre-state while the restore failed, or land
		// before an async delete worker removes the
		// restored object. Either way a single read
		// over-claims cleanup.
		final2Read, ferr := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
		if ferr != nil {
			res.CleanupDetail = "CLEANUP FAILED: second cleanup verification read refused: " + ferr.Error()
			return res, nil
		}
		final2 := snapshotFrom(final2Read, in.Marker)
		if !sameSnapshot(final, final2) {
			res.CleanupDetail = "CLEANUP FAILED: cleanup verification reads disagree (stale replica, async worker or resurrection?); canary state is moving, manual cleanup required"
			return res, nil
		}
		if final.Exists && final.MarkerPresent && !final.SoftDeleted &&
			final.Status != 206 && !final.GraphQLError &&
			!final.AmbiguousNull && !final.SoftError && !final.ObjectNull &&
			final.ContentHash == pre.ContentHash {
			res.CleanupVerified = true
			res.CleanupDetail = "canary object restored and verified identical to pre-state in two agreeing owner reads"
		} else if final.Exists && final.MarkerPresent {
			res.CleanupDetail = fmt.Sprintf("CLEANUP FAILED: marker present after restore but object is not verified identical to pre-state (status %d, softDeleted=%v, hash %s vs %s) — canary may be left altered; manual cleanup required", final.Status, final.SoftDeleted, final.ContentHash[:min(12, len(final.ContentHash))], pre.ContentHash[:min(12, len(pre.ContentHash))])
		} else {
			res.CleanupDetail = fmt.Sprintf("CLEANUP FAILED: after restore, owner read status %d markerPresent=%v — canary object may be left altered/deleted; manual cleanup required", final.Status, final.MarkerPresent)
		}
		return res, nil
	}

	if !altered {
		if writeRes.Exchange.Status == 202 {
			// Async acceptance with an unchanged post-state:
			// the pending effect may still land on the
			// canary after the run, so cleanup is not
			// verified however clean the post-state read
			// was (2026-12-26).
			res.CleanupDetail = "CLEANUP UNKNOWN: write was accepted asynchronously (202) and the post-state is unchanged so far; the pending effect may still land on the canary, manual check required"
			return res, nil
		}
		res.CleanupVerified = true
		res.CleanupDetail = "object unchanged; no cleanup needed"
		return res, nil
	}
	// Altered/deleted with no restore supplied: cleanup
	// is verified only when nothing is left behind.
	// That needs a stable (non-flapping) gone post-state
	// with the marker absent, reached by a delete-shaped
	// write: a PUT/PATCH that 404s the owner view is an
	// ownership transfer (the canary may live on under
	// B), a POST that 404s may be an archive, and a
	// flapping gone state already resurrected once
	// inside the settle window. A GraphQL POST whose
	// post-state explicitly nulls the object is the
	// delete shape and still verifies.
	gone := post.SoftDeleted || (!post.MarkerPresent &&
		(post.ObjectNull || (!post.Exists && (post.Status == 404 || post.Status == 410))))
	deleteShaped := method == "DELETE" || (method == "POST" && post.ObjectNull)
	if gone && deleteShaped && !flapping {
		res.CleanupVerified = true
		res.CleanupDetail = "canary object deleted by the write under test; nothing left behind (re-plant before any second run)"
	} else {
		res.CleanupDetail = "CLEANUP FAILED: canary object left altered, transferred, archived or unstable and no restore exchange was supplied; manual cleanup required"
	}
	return res, nil
}

// snapshotFrom wraps oracle.SnapshotFrom with the
// soft-delete spellings the oracle snapshot does not
// name — archived_at / is_archived / deleted_by on the
// marker-bearing object (lane M). Without it an
// already-archived baseline received the write and an
// archive-delete confirmed only as a generic alteration.
func snapshotFrom(res replay.Result, marker string) oracle.Snapshot {
	snap := oracle.SnapshotFrom(res, marker)
	if id := rawObjectID(res.Exchange.ResponseBody); id != "" {
		// Exact literal id (lane M): the oracle's
		// float64 rendering collapses a float-spelled
		// snowflake neighbour (9007199254740993.0) onto
		// the canary id, defeating the mismatch gate.
		snap.ObjectID = id
	}
	if !snap.SoftDeleted && marker != "" &&
		archivedMarkerObject(res.Exchange.ResponseBody, marker) {
		snap.SoftDeleted = true
	}
	return snap
}

var rawIDFieldRe = regexp.MustCompile(`"(?i:id|_id|uuid|object_id|objectId)"\s*:\s*("[^"]*"|-?[0-9][0-9.eE+-]*)`)

// rawObjectID extracts the first id field's exact
// literal value, canonicalising exact-integer float /
// scientific spellings without float64 rounding.
func rawObjectID(body string) string {
	m := rawIDFieldRe.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	v := strings.TrimSpace(m[1])
	if strings.HasPrefix(v, "\"") {
		return strings.Trim(v, "\"")
	}
	if rat, ok := new(big.Rat).SetString(v); ok && rat.IsInt() {
		return rat.Num().String()
	}
	return v
}

func archivedMarkerObject(body, marker string) bool {
	var root any
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		return false
	}
	var contains func(v any) bool
	contains = func(v any) bool {
		switch t := v.(type) {
		case string:
			if strings.Contains(t, marker) {
				return true
			}
			decoded := t
			for i := 0; i < 2; i++ {
				un, err := url.PathUnescape(decoded)
				if err != nil || un == decoded {
					break
				}
				decoded = un
				if strings.Contains(decoded, marker) {
					return true
				}
			}
			for _, enc := range []*base64.Encoding{
				base64.StdEncoding, base64.RawStdEncoding,
				base64.URLEncoding, base64.RawURLEncoding,
			} {
				if strings.Contains(t, enc.EncodeToString([]byte(marker))) {
					return true
				}
			}
			return false
		case map[string]any:
			for _, val := range t {
				if contains(val) {
					return true
				}
			}
		case []any:
			for _, e := range t {
				if contains(e) {
					return true
				}
			}
		}
		return false
	}
	found := false
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if contains(t) && archiveFieldsSet(t) {
				found = true
			}
			for _, val := range t {
				walk(val)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(root)
	return found
}

func archiveFieldsSet(obj map[string]any) bool {
	for _, k := range []string{"archived_at", "archivedAt", "deleted_by", "deletedBy", "discarded_at", "discardedAt", "removed_at", "removedAt", "deleted_at", "deletedAt", "deleted_on", "trashed_at", "archived_by", "archivedBy"} {
		switch ts := obj[k].(type) {
		case string:
			t := strings.ToLower(strings.TrimSpace(ts))
			// Zero-time / epoch / -1 sentinels are not
			// deletions (lane M wave2, bfla parity).
			if t != "" && t != "0" && t != "null" && t != "none" && t != "false" &&
				t != "-1" && !strings.HasPrefix(t, "0001-01-01") &&
				!strings.HasPrefix(t, "1970-01-01") {
				return true
			}
		case float64:
			if ts > 0 {
				return true
			}
		case bool:
			if ts {
				return true
			}
		}
	}
	for _, k := range []string{"is_archived", "isArchived", "trashed", "discarded", "is_deleted", "isDeleted", "deleted", "is_trashed", "archived", "isTrashed"} {
		switch t := obj[k].(type) {
		case bool:
			if t {
				return true
			}
		case string:
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "true", "1", "yes", "on":
				return true
			}
		case float64:
			if t > 0 {
				return true
			}
		}
	}
	for _, k := range []string{"status", "state"} {
		if str, ok := obj[k].(string); ok {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "archived", "deleted", "trashed", "removed", "soft_deleted", "soft-deleted":
				return true
			}
		}
	}
	return false
}

// writeClass mirrors oracle.JudgeWrite's method ->
// finding-class mapping for decisions Run makes
// before (or instead of) the oracle, so every
// decision leaving Run carries its class.
func writeClass(method string) oracle.Class {
	switch method {
	case "DELETE":
		return oracle.ClassObjectDelete
	case "POST":
		return oracle.ClassStateTransition
	default:
		return oracle.ClassObjectWrite
	}
}

// sameSnapshot reports full snapshot equality. The
// canonical ContentHash strips volatile fields
// (deleted_at, version, etag, timestamps), so hash
// equality alone cannot prove a state is stable: a
// background soft-delete or version bump hashes
// identical. Stability, settle-flap and cleanup-pair
// checks therefore compare every field.
func sameSnapshot(a, b oracle.Snapshot) bool {
	return a.Exists == b.Exists && a.Status == b.Status &&
		a.MarkerPresent == b.MarkerPresent && a.MarkerHash == b.MarkerHash &&
		a.MarkerPath == b.MarkerPath && a.ContentHash == b.ContentHash &&
		a.ETag == b.ETag && a.Version == b.Version &&
		a.TransportErr == b.TransportErr && a.SoftDeleted == b.SoftDeleted &&
		a.ObjectNull == b.ObjectNull && a.BodyEmpty == b.BodyEmpty &&
		a.GraphQLError == b.GraphQLError && a.ObjectID == b.ObjectID &&
		a.JSONBody == b.JSONBody && a.AmbiguousNull == b.AmbiguousNull &&
		a.SoftError == b.SoftError &&
		a.PublicAccess == b.PublicAccess &&
		a.PublicWriteAccess == b.PublicWriteAccess &&
		a.AuthChallenge == b.AuthChallenge &&
		a.SystematicRefusal == b.SystematicRefusal &&
		slices.Equal(a.SharedWithHashes, b.SharedWithHashes) &&
		slices.Equal(a.SharedWriteWithHashes, b.SharedWriteWithHashes) &&
		slices.Equal(a.DeniedWithHashes, b.DeniedWithHashes) &&
		a.SharingKnown == b.SharingKnown && a.AmbiguousBody == b.AmbiguousBody
}

// preStateShapeRefusal returns why a marker-bearing
// pre-state still does not prove a live canary object,
// or "" when it does. Mirrors JudgeWrite's no-pre-state
// shapes, enforced before any write traffic instead of
// after it. The numeric-id check is deliberately
// narrow: a slug/UUID read URL beside a numeric body
// id is a common alias shape, but /notes/1 returning
// {"id":2,...} names a different object than the one
// the write would hit.
func preStateShapeRefusal(pre oracle.Snapshot, readURL string) string {
	switch {
	case pre.Status == 206:
		return "canary pre-state is partial content (206); a truncated baseline cannot prove the write target"
	case pre.ObjectNull || pre.AmbiguousNull:
		return "canary pre-state already nulls the object (marker merely echoed); write proof has no baseline"
	case pre.SoftError:
		return "canary pre-state is a soft-error envelope echoing the marker, not the canary object"
	case pre.GraphQLError:
		return "canary pre-state carries GraphQL errors; a partial/error baseline cannot prove the write target"
	case pre.AuthChallenge:
		return "canary pre-state carried an authentication challenge; a challenged read is not a canary baseline"
	}
	if u, err := url.Parse(readURL); err == nil && pre.ObjectID != "" {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		last := parts[len(parts)-1]
		if isAllDigits(last) && isAllDigits(pre.ObjectID) &&
			strings.TrimLeft(last, "0") != strings.TrimLeft(pre.ObjectID, "0") {
			return fmt.Sprintf("canary pre-state body names object %s but the read URL addresses object %s; refusing a write at an unproven target", pre.ObjectID, last)
		}
	}
	return ""
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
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

// foldAuthName folds a credential-bearing name to what
// a reader (or a lenient backend) sees: invisible
// format/combining characters dropped, fullwidth ASCII
// folded. Review 2026-12-28: "?ｔoken=" and
// "?tok\u200ben=" in a recorded URL carried the admin
// credential past the recorded-URL check proofcontract
// had already bound in pack URLs.
func foldAuthName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			continue
		}
		switch {
		case r >= 'ａ' && r <= 'ｚ':
			r = 'a' + (r - 'ａ')
		case r >= 'Ａ' && r <= 'Ｚ':
			r = 'a' + (r - 'Ａ')
		case r >= '０' && r <= '９':
			r = '0' + (r - '０')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// authShaped matches credential-bearing names by
// (lane K wave2, 2026-12-30: aligned with bfla's
// fold/segment/camel rules — the weaker local copy let
// X-JWT and fullwidth-token recorded headers and an
// owner secret under an innocuous identity header
// manufacture write/delete proof)
// whole segment, so "author"/"secretary" stay ordinary
// while x_api_key, x-password and x-credential count.
// Bracketed/nested spellings (token[], user[password])
// and camel-glued key compounds (AccessKey, SigningKey)
// count too (review 2026-12-28); metadata compounds
// (token_type, password_hint) name no credential.
func authShaped(name string) bool {
	folded := foldAuthName(name)
	n := strings.ToLower(folded)
	switch strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(n) {
	case "token_type", "password_hint", "auth_type",
		"credential_type", "session_type":
		return false
	}
	if parts := strings.FieldsFunc(folded, func(r rune) bool {
		return r == '[' || r == ']'
	}); len(parts) > 1 || (len(parts) == 1 && parts[0] != folded) {
		for _, part := range parts {
			if authShaped(part) {
				return true
			}
		}
		return false
	}
	switch n {
	case "authorization", "cookie", "set-cookie", "proxy-authorization", "bearer",
		// Identity-assertion headers (mirrors the replay
		// engine's strip list): a recorded X-Forwarded-User
		// replayed as the low identity, or the same value
		// supplied by both identities, manufactures proof
		// on any backend that trusts the assertion.
		"x-forwarded-user", "x-remote-user", "remote-user",
		"x-user", "x-user-id", "x-user-email",
		"x-authenticated-user", "x-original-user",
		"x-forwarded-email", "x-forwarded-preferred-username",
		"x-forwarded-groups", "x-forwarded-roles",
		"x-remote-groups", "x-remote-email", "remote-groups",
		"remote-email", "x-groups", "x-roles",
		"x-auth-request-user", "x-auth-request-email",
		"x-auth-request-groups", "x-on-behalf-of",
		"x-impersonate", "x-impersonation":
		return true
	}
	segments := strings.FieldsFunc(n, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	})
	for i, seg := range segments {
		switch seg {
		case "token", "secret", "session", "auth", "apikey",
			"password", "passwd", "credential", "credentials",
			"cookie", "authorization", "bearer",
			// Identity/role material replay would send
			// verbatim: an admin recording's X-Role or
			// X-JWT replayed as the low identity
			// manufactures function-level proof.
			"jwt", "signature", "otp", "private", "key",
			"role", "roles", "identity", "principal",
			"passphrase", "pwd", "passcode", "pass",
			"csrf", "xsrf", "oauth", "oidc", "saml",
			"hmac", "totp", "mfa", "digest", "assertion",
			"authenticate", "authentication", "authorisation",
			"sid", "sess", "sig", "impersonate", "behalf",
			// Identity-asserting segments stateverify
			// already refused (x-user-id kin present an
			// identity just as a token does).
			"user", "userid", "username", "account", "accountid",
			"customer", "customerid", "member", "memberid",
			"owner", "ownerid":
			return true
		case "api":
			if i+1 < len(segments) && segments[i+1] == "key" {
				return true
			}
		default:
			// Glued compounds: sessionid, accesstoken, xapikey.
			if strings.HasPrefix(seg, "session") ||
				strings.HasSuffix(seg, "token") ||
				strings.Contains(seg, "apikey") {
				return true
			}
			// Camel-glued compounds lower-case to one
			// segment: secretKey, passwordHash,
			// credentialValue, tokenValue, authHeader.
			// The remainder must be a credential-shaped
			// suffix word, so author/secretary/tokenizer
			// stay ordinary. Suffix compounds
			// (userPassword, adminRole) count too, with
			// a narrower keyword set (obsession/monkey
			// must not match session/key).
			for _, kw := range []string{
				"secret", "password", "credential", "credentials",
				"token", "auth", "bearer", "private", "role",
				"jwt", "otp", "passphrase", "key",
			} {
				if strings.HasPrefix(seg, kw) {
					switch seg[len(kw):] {
					case "key", "token", "value", "hash", "header",
						"id", "code", "s", "cookie", "name":
						return true
					}
				}
			}
			for _, kw := range []string{
				"password", "credential", "credentials",
				"secret", "role", "auth", "jwt", "passphrase",
			} {
				if len(seg) > len(kw) && strings.HasSuffix(seg, kw) {
					return true
				}
			}
		}
	}
	// Camel-glued compounds split into words before the
	// segment logic lower-cases them away: AccessKey,
	// SigningKey and awsSecretAccessKey name the key
	// they carry, while authorId / secretaryId /
	// tokenizerConfig / keyboard stay ordinary words.
	for _, seg := range strings.FieldsFunc(folded, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	}) {
		words := camelWords(seg)
		if len(words) < 2 {
			continue
		}
		for _, word := range words {
			switch strings.ToLower(word) {
			case "token", "secret", "session", "auth", "apikey",
				"password", "passwd", "credential", "credentials",
				"cookie", "authorization", "bearer", "jwt",
				"signature", "otp", "private", "key", "role",
				"roles", "identity", "principal", "passphrase",
				"pwd", "passcode", "csrf", "xsrf", "oauth",
				"oidc", "saml", "hmac", "totp", "mfa", "sid",
				"sess", "sig", "impersonate", "behalf":
				return true
			}
		}
	}
	return false
}

// camelWords splits one name segment on camelCase humps
// (accessKey -> access, Key; APIKey -> API, Key).
func camelWords(seg string) []string {
	runes := []rune(seg)
	var words []string
	start := 0
	for i := 1; i < len(runes); i++ {
		if !unicode.IsUpper(runes[i]) {
			continue
		}
		prev := runes[i-1]
		nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
		if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
			(unicode.IsUpper(prev) && nextLower) {
			words = append(words, string(runes[start:i]))
			start = i
		}
	}
	return append(words, string(runes[start:]))
}

// stripAuthScheme removes a leading auth scheme word
// (Bearer/Basic/Token, any case) so the same underlying
// credential spelled under different schemes compares
// equal. Returns v unchanged when no scheme is present.
func stripAuthScheme(v string) string {
	for _, scheme := range []string{"bearer", "basic", "token"} {
		if len(v) > len(scheme) && strings.EqualFold(v[:len(scheme)], scheme) {
			rest := v[len(scheme):]
			if rest[0] == ' ' || rest[0] == '\t' || rest[0] == ':' {
				return strings.TrimSpace(strings.TrimLeft(rest, " \t:"))
			}
		}
	}
	return v
}

// credentialValues collects an identity's credential
// values, normalised (trimmed, surrounding quotes and
// auth scheme stripped), from auth-shaped headers and
// cookies. Both spellings are kept so an exact match
// under any scheme still collides. With includeNonAuth
// every header value is collected too, so a credential
// one side declares under an auth name still collides
// when the other side carries the same value under an
// innocuous name (review 2026-12-23).
func credentialValues(id models.Identity, includeNonAuth bool) map[string]bool {
	out := map[string]bool{}
	var add func(v string)
	add = func(v string) {
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = strings.TrimSpace(v[1 : len(v)-1])
		}
		if v == "" {
			return
		}
		// Every spelling of the same credential must
		// collide: scheme word (any whitespace), cookie
		// attributes, name=value cookie form, percent
		// encoding, base64 padding, and a Basic payload
		// against its decoded user:password form.
		variants := []string{v, stripAuthScheme(v)}
		if i := strings.Index(variants[1], ";"); i >= 0 {
			variants = append(variants, strings.TrimSpace(variants[1][:i]))
		}
		for _, base := range append([]string{}, variants...) {
			if _, after, ok := strings.Cut(base, "="); ok && after != "" {
				variants = append(variants, strings.TrimSpace(after))
			}
			if un, err := url.PathUnescape(base); err == nil && un != base {
				variants = append(variants, un)
			}
			if trimmed := strings.TrimRight(base, "="); trimmed != base && trimmed != "" {
				variants = append(variants, trimmed)
			}
		}
		if len(v) > 5 && strings.EqualFold(v[:5], "basic") {
			payload := stripAuthScheme(v)
			for _, enc := range []*base64.Encoding{
				base64.StdEncoding, base64.RawStdEncoding,
				base64.URLEncoding, base64.RawURLEncoding,
			} {
				if decoded, err := enc.DecodeString(payload); err == nil && len(decoded) > 0 {
					variants = append(variants, string(decoded))
				}
			}
		}
		for _, variant := range variants {
			variant = strings.TrimSpace(strings.Trim(variant, "\""))
			if variant != "" {
				out[variant] = true
			}
		}
		// Cookie-pair spelling: "theme=dark; session=x"
		// presents session=x among the pairs (the local
		// rule the bfla copy lacked).
		if strings.Contains(v, ";") {
			for _, pair := range strings.Split(v, ";") {
				if _, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && value != "" {
					add(value)
				}
			}
		}
	}
	for name, value := range id.AuthHeaders {
		if includeNonAuth || authShaped(name) {
			add(value)
		}
	}
	for _, value := range id.Cookies {
		add(value)
	}
	return out
}

// sharedCredential reports whether both identities
// present the same credential value, in any Bearer
// spelling: the "low-privilege" replay would really
// be the admin, manufacturing proof. A value one side
// carries under an auth-shaped name (or as a cookie)
// counts as a credential wherever the other side
// carries it, including under an innocuous header name
// a backend might read as auth. A value both sides
// carry only under non-auth names (a tenant selector)
// does not count.
func sharedCredential(a, b models.Identity) bool {
	aAuth, bAuth := credentialValues(a, false), credentialValues(b, false)
	aAll, bAll := credentialValues(a, true), credentialValues(b, true)
	for v := range aAuth {
		if bAll[v] {
			return true
		}
	}
	for v := range bAuth {
		if aAll[v] {
			return true
		}
	}
	return false
}

// unsafePathSegments reports whether a URL path carries
// a dot segment or a backslash: servers that normalise
// "/notes/note-1/../note-2" (or the %2e%2e / backslash
// spellings, already %-decoded in url.URL.Path) route
// the write to a different object than the prefix check
// approved.
func unsafePathSegments(path string) bool {
	if strings.Contains(path, "\\") {
		return true
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// idLikeSegment reports whether a path segment names an
// object rather than a collection: it carries a digit or
// a separator (note-1, Addresss/7, a UUID), or is a long
// token. A short pure-alpha segment (notes, alice) is a
// collection or username: what sits beneath it is not
// thereby the canary object.
func idLikeSegment(seg string) bool {
	if len(seg) >= 20 {
		return true
	}
	for _, c := range seg {
		if (c >= '0' && c <= '9') || c == '-' || c == '_' {
			return true
		}
	}
	return false
}

// encodedSeparator reports whether the escaped path
// carries an encoded slash/backslash: servers disagree
// on whether %2F is a separator or segment data, so the
// binder must not trust either reading.
func encodedSeparator(u *url.URL) bool {
	esc := strings.ToLower(u.EscapedPath())
	return strings.Contains(esc, "%2f") || strings.Contains(esc, "%5c")
}

// sameObjectTarget reports whether the write URL (b)
// addresses the object the read URL (a) proves is a
// canary: same scheme+host, identical query (the query
// may carry the object id — /notes?id=1 vs ?id=2 are
// different objects at the same path), and paths equal
// or the write path a child of an id-like read path
// (item read vs /trash suffix). Directional: a parent
// collection write under an item read, and an item write
// under a collection read, are both unbound — the marker
// in a collection body does not prove which item it is,
// and a collection write can destroy far more than the
// canary. Traversing or encoded-separator paths bind
// nothing.
func sameObjectTarget(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	if !strings.EqualFold(ua.Scheme, ub.Scheme) ||
		!strings.EqualFold(ua.Host, ub.Host) {
		return false
	}
	if ua.RawQuery != ub.RawQuery {
		return false
	}
	if unsafePathSegments(ua.Path) || unsafePathSegments(ub.Path) ||
		encodedSeparator(ua) || encodedSeparator(ub) {
		return false
	}
	pa := strings.TrimSuffix(ua.Path, "/")
	pb := strings.TrimSuffix(ub.Path, "/")
	if pa == "" || pb == "" {
		return false
	}
	if pa == pb {
		// Review 2026-12-27: equal paths alone bound a
		// GraphQL mutation / collection delete at an
		// unproven object (read POST /graphql, write
		// mutation deleteDocument(id:999)). The equal
		// path must itself name the object: id-like last
		// segment, or an id query parameter.
		parts := strings.Split(strings.Trim(pa, "/"), "/")
		if idLikeSegment(parts[len(parts)-1]) {
			return true
		}
		// Identity objects are named by username:
		// /users/alice is an object, /notes is not.
		if len(parts) >= 2 {
			switch strings.ToLower(parts[len(parts)-2]) {
			case "users", "user", "accounts", "account", "profiles", "members":
				return true
			}
		}
		q := ua.Query()
		for _, key := range []string{"id", "object_id", "objectId"} {
			if q.Get(key) != "" {
				return true
			}
		}
		return false
	}
	if !strings.HasPrefix(pb, pa+"/") {
		return false
	}
	parts := strings.Split(strings.Trim(pa, "/"), "/")
	if !idLikeSegment(parts[len(parts)-1]) {
		return false
	}
	// Only a single non-id action suffix binds (/trash,
	// /archive, /comments): a deeper path or an id-like
	// child segment addresses a sub-object
	// (/notes/note-1/comments/comment-9), whose deletion
	// is not a write/delete of the canary object itself
	// and must not confirm as one (2026-12-26).
	suffix := pb[len(pa)+1:]
	return !strings.Contains(suffix, "/") && !idLikeSegment(suffix)
}

// bodyAddressesObject covers the GraphQL shape: REST
// read /notes/g1, mutation POST /graphql with the
// object ID in the body. The ID is the read path's
// last segment and must appear in the write body as a
// delimited token — a substring of a longer ID ("g1"
// inside "g12") binds nothing — on the same scheme+
// host, with no traversing path on either leg.
func bodyAddressesObject(readURL string, leg models.Exchange) bool {
	ua, errA := url.Parse(readURL)
	ub, errB := url.Parse(leg.URL)
	if errA != nil || errB != nil ||
		!strings.EqualFold(ua.Scheme, ub.Scheme) ||
		!strings.EqualFold(ua.Host, ub.Host) ||
		unsafePathSegments(ua.Path) || unsafePathSegments(ub.Path) ||
		encodedSeparator(ua) || encodedSeparator(ub) {
		return false
	}
	// A query carrier on either leg can name a different
	// operation/object than the body the binder inspected
	// (GraphQL-over-GET mutation beside a benign body, an
	// ?id= overriding the path id): refuse, do not guess.
	if ua.RawQuery != "" || ub.RawQuery != "" {
		return false
	}
	parts := strings.Split(strings.Trim(ua.Path, "/"), "/")
	if len(parts) == 0 {
		return false
	}
	id := parts[len(parts)-1]
	if len(id) < 2 || !idLikeSegment(id) {
		return false
	}
	// Review 2026-12-27: the canary id appearing as an
	// unrelated field beside a mutation aimed at another
	// id ({"query":"mutation{deleteDocument(id:999)}",
	// "variables":{"ref":"42"}}) bound a destructive
	// write to an unproven object. Any id-shaped field
	// or GraphQL id argument naming a different id
	// refuses the binding outright.
	if bodyNamesForeignID(leg.RequestBody, id) {
		return false
	}
	isIDChar := func(c byte) bool {
		return c == '-' || c == '_' || c == '.' ||
			(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z')
	}
	for from := 0; ; {
		idx := strings.Index(leg.RequestBody[from:], id)
		if idx < 0 {
			return false
		}
		start := from + idx
		end := start + len(id)
		beforeOK := start == 0 || !isIDChar(leg.RequestBody[start-1])
		afterOK := end == len(leg.RequestBody) || !isIDChar(leg.RequestBody[end])
		if beforeOK && afterOK {
			return true
		}
		from = start + 1
	}
}

// nestedSwapTarget binds a parent-swap write: read
// /users/7/notes/42 (owner parent, canary child) and
// write /users/9/notes/42 (peer parent, same canary
// child). Same scheme/host, same segment count, non-id
// segments identical, last id segment identical, and
// exactly one earlier id segment differs. The canary
// child is still the object under test; only the
// parent binding changes, which is exactly the nested
// BOLA question (parent checked, child not — or the
// reverse). Restore legs never use this: restore must
// address the owner URL itself.
func nestedSwapTarget(readURL, writeURL string) bool {
	ua, errA := url.Parse(readURL)
	ub, errB := url.Parse(writeURL)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	if !strings.EqualFold(ua.Scheme, ub.Scheme) ||
		!strings.EqualFold(ua.Host, ub.Host) {
		return false
	}
	if unsafePathSegments(ua.Path) || unsafePathSegments(ub.Path) ||
		encodedSeparator(ua) || encodedSeparator(ub) {
		return false
	}
	// Query/fragment carriers and trailing action
	// segments never bind a swap write.
	if ua.RawQuery != "" || ub.RawQuery != "" ||
		ua.Fragment != "" || ub.Fragment != "" {
		return false
	}
	pa := strings.Split(strings.Trim(ua.Path, "/"), "/")
	pb := strings.Split(strings.Trim(ub.Path, "/"), "/")
	if len(pa) != len(pb) || len(pa) < 4 {
		return false
	}
	isID := func(seg string) bool {
		if seg == "" {
			return false
		}
		digits := true
		for _, c := range seg {
			if c < '0' || c > '9' {
				digits = false
				break
			}
		}
		if digits {
			return true
		}
		// UUID / long token shapes count as ids too,
		// with the strict replayplan character set:
		// slugs with punctuation are not ids.
		if len(seg) >= 16 {
			hasDigit, hasLetter := false, false
			for _, c := range seg {
				switch {
				case c >= '0' && c <= '9':
					hasDigit = true
				case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
					hasLetter = true
				case c == '-' || c == '_':
				default:
					return false
				}
			}
			return hasDigit && hasLetter
		}
		return false
	}
	lastID := -1
	for i, seg := range pa {
		if isID(seg) {
			lastID = i
		}
	}
	if lastID < 0 || pa[lastID] != pb[lastID] {
		return false
	}
	if lastID != len(pa)-1 {
		return false // trailing action/sub-resource segment
	}
	differingIDs := 0
	for i := range pa {
		if pa[i] == pb[i] {
			continue
		}
		if i == lastID || !isID(pa[i]) || !isID(pb[i]) {
			return false
		}
		differingIDs++
	}
	return differingIDs == 1
}

// bodyIDFieldValues returns every id-shaped field /
// GraphQL argument value in body: JSON keys and bare
// arguments whose name is id, *_id, *-id or *Id
// (note_id, target_id, noteId — lane M: the substring
// key list missed *_id JSON keys, so a mutation naming
// a foreign object beside a decoy ref bound anyway).
var unicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

func bodyIDFieldValues(body string) []string {
	// A JSON server decodes \u0069d to id (lane M
	// wave2): scan the decoded spelling too.
	body = unicodeEscapeRe.ReplaceAllStringFunc(body, func(m string) string {
		n, err := strconv.ParseInt(m[2:], 16, 32)
		if err != nil {
			return m
		}
		return string(rune(n))
	})
	var out []string
	isIDKey := func(key string) bool {
		lower := strings.ToLower(key)
		return lower == "id" || lower == "_id" || lower == "uuid" ||
			strings.HasSuffix(lower, "_id") || strings.HasSuffix(lower, "-id") ||
			strings.HasSuffix(key, "Id") || strings.HasSuffix(lower, "objectid")
	}
	seen := map[string]bool{}
	add := func(v string) {
		switch v {
		case "", "ID", "String", "Int", "Float", "Boolean":
			return
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, m := range jsonBodyKeyRe.FindAllStringSubmatchIndex(body, -1) {
		key := body[m[2]:m[3]]
		if !isIDKey(key) {
			continue
		}
		rest := strings.TrimLeft(body[m[1]:], " \t\r\n:\"")
		end := 0
		for end < len(rest) {
			c := rest[end]
			if c == '-' || c == '_' || c == '.' ||
				(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') {
				end++
				continue
			}
			break
		}
		if end > 0 {
			add(rest[:end])
		}
	}
	// Bare GraphQL arguments: deleteNote(note_id: 999).
	for _, m := range bareIDArgRe.FindAllStringSubmatch(body, -1) {
		if isIDKey(m[1]) {
			add(m[2])
		}
	}
	return out
}

var bareIDArgRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*"?([A-Za-z0-9][A-Za-z0-9_.-]*)`)

// bodyNamesForeignID reports whether body carries an
// id-shaped field/argument naming an id other than want.
func bodyNamesForeignID(body, want string) bool {
	for _, v := range bodyIDFieldValues(body) {
		if v != want {
			return true
		}
	}
	return false
}

// jsonBodyKeyRe finds every JSON object key in a
// recorded body, duplicates included (mirrors bfla).
var jsonBodyKeyRe = regexp.MustCompile(`"([^"\\]{1,128})"\s*:`)

// bodyCarriesCredential spots credential-shaped JSON/form
// fields with non-empty values in a recorded body.
// Review 2026-12-28 second pass: double-encoded
// carriers (%2574oken=…, a double-escaped JSON key)
// decoded only halfway, so the scan also runs over
// bounded decoded variants (unicode escapes and
// percent, composed).
func bodyCarriesCredential(body string) bool {
	seen := map[string]bool{body: true}
	frontier := []string{body}
	for round := 0; round < 4 && len(seen) < 16; round++ {
		var next []string
		for _, v := range frontier {
			if bodyCarriesCredentialPlain(v) {
				return true
			}
			for _, dec := range []string{
				decodeJSONUnicodeEscapes(v), pctDecodeScan(v),
			} {
				if dec != v && !seen[dec] && len(seen) < 16 {
					seen[dec] = true
					next = append(next, dec)
				}
			}
		}
		frontier = next
	}
	for _, v := range frontier {
		if bodyCarriesCredentialPlain(v) {
			return true
		}
	}
	return false
}

func bodyCarriesCredentialPlain(body string) bool {
	decoded := decodeJSONUnicodeEscapes(body)
	for _, m := range jsonBodyKeyRe.FindAllStringSubmatchIndex(decoded, -1) {
		if !bodyCredentialKey(decoded[m[2]:m[3]]) {
			continue
		}
		if credentialValuePresent(decoded[m[1]:]) {
			return true
		}
	}
	for _, pair := range strings.FieldsFunc(decoded, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		name = queryUnescapeRepeated(name)
		if !bodyCredentialKey(strings.TrimSpace(name)) {
			continue
		}
		value = queryUnescapeRepeated(value)
		if credentialValuePresent(value) {
			return true
		}
	}
	return false
}

// credentialValuePresent reports whether the text after
// a credential key carries an actual value. Empty,
// null, a {{marker}} canary plant and redacted
// placeholders are not credentials.
func credentialValuePresent(rest string) bool {
	rest = strings.TrimLeft(rest, " \t\r\n:\"'")
	if rest == "" || strings.HasPrefix(rest, "}") ||
		strings.HasPrefix(rest, "]") || strings.HasPrefix(rest, ",") ||
		strings.HasPrefix(rest, "&") || strings.HasPrefix(rest, "{{marker}}") {
		return false
	}
	lower := strings.ToLower(rest)
	for _, placeholder := range []string{
		"null", "redacted", "<redacted>", "[redacted]", "***",
	} {
		if strings.HasPrefix(lower, placeholder) {
			return false
		}
	}
	return true
}

// bodyCredentialKey judges a recorded-body field name.
// It is narrower than authShaped: a role/identity/private
// payload field is the function being invoked, not auth
// material, and a bare "key" is an ordinary KV field —
// but a qualified key (access_key, AccessKey,
// signingKey) and every token/password/secret/session
// spelling names the credential it carries. Metadata
// compounds (token_type, grant_type) stay ordinary.
func bodyCredentialKey(name string) bool {
	folded := foldAuthName(name)
	n := strings.ToLower(folded)
	normalised := strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(n)
	switch normalised {
	case "token_type", "password_hint", "auth_type",
		"credential_type", "session_type", "grant_type":
		return false
	}
	if parts := strings.FieldsFunc(folded, func(r rune) bool {
		return r == '[' || r == ']'
	}); len(parts) > 1 || (len(parts) == 1 && parts[0] != folded) {
		for _, part := range parts {
			if bodyCredentialKey(part) {
				return true
			}
		}
		return false
	}
	words := []string{}
	for _, seg := range strings.FieldsFunc(folded, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	}) {
		for _, word := range camelWords(seg) {
			words = append(words, strings.ToLower(word))
		}
		// Glued lowercase compounds: accesstoken,
		// sessionid, xapikey.
		lower := strings.ToLower(seg)
		if strings.HasSuffix(lower, "token") ||
			strings.HasPrefix(lower, "session") ||
			strings.Contains(lower, "apikey") {
			return true
		}
	}
	for i, word := range words {
		switch word {
		case "token", "password", "passwd", "pwd", "passcode", "pass",
			"secret", "session", "auth", "authorization",
			"cookie", "credential", "credentials", "jwt",
			"bearer", "signature", "apikey", "csrf", "xsrf",
			"otp", "passphrase", "sid", "sess", "sig":
			return true
		case "key":
			if i > 0 {
				switch words[i-1] {
				case "api", "access", "secret", "private",
					"signing", "master", "encryption",
					"session", "auth", "client":
					return true
				}
			}
		}
	}
	return false
}

// graphqlEqualPathBinding binds the GraphQL shape where
// read and write share one endpoint path: the write body
// must name exactly one id value, and the read body (when
// it names ids) must name the same one. A read naming
// id:42 beside a write mutation at id:999 refuses; a
// collection DELETE with no body id refuses.
func graphqlEqualPathBinding(read, write models.Exchange) bool {
	ua, errA := url.Parse(read.URL)
	ub, errB := url.Parse(write.URL)
	if errA != nil || errB != nil ||
		!strings.EqualFold(ua.Scheme, ub.Scheme) ||
		!strings.EqualFold(ua.Host, ub.Host) ||
		ua.Path != ub.Path || ua.RawQuery != "" || ub.RawQuery != "" {
		return false
	}
	// Object id must match read; owner-identity fields
	// (ownerId etc, the second-identifier shape) may
	// differ — they name the actor, not the target.
	writeIDs := map[string]bool{}
	for _, kv := range bodyIDPairs(write.RequestBody) {
		lk := strings.ToLower(kv[0])
		if strings.Contains(lk, "owner") || strings.Contains(lk, "user") || strings.Contains(lk, "author") || strings.Contains(lk, "actor") || strings.Contains(lk, "account") {
			continue
		}
		writeIDs[kv[1]] = true
	}
	if len(writeIDs) != 1 {
		return false
	}
	for id := range bodyIDValues(read.RequestBody) {
		if !writeIDs[id] {
			return false
		}
	}
	return true
}

func bodyIDValues(body string) map[string]bool {
	out := map[string]bool{}
	for _, v := range bodyIDFieldValues(body) {
		out[v] = true
	}
	return out
}

func bodyIDPairs(body string) [][2]string {
	var out [][2]string
	for _, m := range regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)"?\s*[:=]\s*"?([A-Za-z0-9][A-Za-z0-9_.-]*)`).FindAllStringSubmatch(body, -1) {
		lk := strings.ToLower(m[1])
		if !(lk == "id" || lk == "_id" || lk == "uuid" || strings.HasSuffix(lk, "_id") || strings.HasSuffix(lk, "-id") || strings.HasSuffix(m[1], "Id") || strings.HasSuffix(lk, "objectid")) {
			continue
		}
		switch m[2] {
		case "", "ID", "String", "Int", "Float", "Boolean":
			continue
		}
		out = append(out, [2]string{m[1], m[2]})
	}
	return out
}
