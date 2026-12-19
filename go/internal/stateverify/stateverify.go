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
	"net/url"
	"strings"
	"time"
	"unicode"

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
	if in.Owner.Label == "" || in.As.Label == "" || in.Owner.Label == in.As.Label {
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
	if rm := strings.ToUpper(strings.TrimSpace(in.Read.Method)); rm != "" && rm != "GET" && rm != "POST" {
		return Result{}, fmt.Errorf("stateverify: snapshot read method %q is not GET or a GraphQL query; refusing a destructive snapshot leg", rm)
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
		for _, h := range leg.RequestHeaders {
			if h.Present && authShaped(h.Name) {
				return Result{}, fmt.Errorf("stateverify: recorded header %q carries auth material; identities supply auth, recorded requests must not", h.Name)
			}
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
		!bodyAddressesObject(in.Read.URL, in.Write) {
		return Result{}, fmt.Errorf("stateverify: write URL does not address the canary object read URL addresses; refusing an unbound write target")
	}
	if in.Restore != nil && !sameObjectTarget(in.Read.URL, in.Restore.URL) &&
		!bodyAddressesObject(in.Read.URL, *in.Restore) {
		return Result{}, fmt.Errorf("stateverify: restore URL does not address the canary object read URL addresses; refusing")
	}

	// Pre-state as owner. The read exchange is labelled
	// with B so the engine's same-identity guard does not
	// fire; auth material comes from Owner regardless.
	preRead, err := in.Engine.Replay(ctx, relabel(in.Read, in.As.Label), in.Owner)
	if err != nil {
		return Result{}, fmt.Errorf("pre-state snapshot: %w", err)
	}
	pre := oracle.SnapshotFrom(preRead, in.Marker)
	if pre.SoftDeleted {
		// Already deleted before B's write: sending the
		// write could only manufacture a delete verdict.
		return Result{
			Decision: oracle.Decision{
				Verdict: oracle.Inconclusive, Rule: oracle.RuleNoPreState,
				OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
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
	post := oracle.SnapshotFrom(postRead, in.Marker)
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
		extra := oracle.SnapshotFrom(extraRead, in.Marker)
		if extra.Exists != post.Exists || extra.MarkerPresent != post.MarkerPresent ||
			extra.ContentHash != post.ContentHash || extra.ObjectNull != post.ObjectNull ||
			extra.SoftDeleted != post.SoftDeleted || extra.Status != post.Status ||
			extra.GraphQLError != post.GraphQLError || extra.BodyEmpty != post.BodyEmpty ||
			extra.TransportErr != post.TransportErr {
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

	if flapping {
		decision = oracle.Decision{
			Verdict: oracle.Inconclusive, Rule: oracle.RuleStateAmbiguous,
			OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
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
		!post.Exists || !post.MarkerPresent ||
		post.ObjectNull || post.SoftDeleted ||
		post.ContentHash != pre.ContentHash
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
		if final.Exists && final.MarkerPresent && !final.SoftDeleted &&
			final.ContentHash == pre.ContentHash {
			res.CleanupVerified = true
			res.CleanupDetail = "canary object restored and verified identical to pre-state in owner read"
		} else if final.Exists && final.MarkerPresent {
			res.CleanupDetail = fmt.Sprintf("CLEANUP FAILED: marker present after restore but object differs from pre-state (softDeleted=%v, hash %s != %s) — canary left altered; manual cleanup required", final.SoftDeleted, final.ContentHash[:min(12, len(final.ContentHash))], pre.ContentHash[:min(12, len(pre.ContentHash))])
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
	if post.ObjectNull || (!post.Exists && (post.Status == 404 || post.Status == 410)) {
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

// authShaped matches credential-bearing header names by
// whole segment (mirrors bfla): "author" stays ordinary
// while x_api_key, x-password and x-credential count.
func authShaped(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "authorization", "cookie", "set-cookie", "proxy-authorization", "bearer",
		"x-forwarded-user", "x-remote-user", "x-on-behalf-of", "x-impersonate":
		return true
	}
	segments := strings.FieldsFunc(n, func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	})
	for i, seg := range segments {
		switch seg {
		case "token", "secret", "session", "auth", "apikey",
			"password", "passwd", "credential", "credentials",
			"cookie", "authorization", "bearer":
			return true
		case "api":
			if i+1 < len(segments) && segments[i+1] == "key" {
				return true
			}
		default:
			if strings.HasPrefix(seg, "session") ||
				strings.HasSuffix(seg, "token") ||
				strings.Contains(seg, "apikey") {
				return true
			}
		}
	}
	return false
}

// credentialValues collects an identity's credential
// values, normalised (trimmed, Bearer prefix stripped),
// from auth-shaped headers and cookies.
func credentialValues(id models.Identity) map[string]bool {
	out := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
			v = strings.TrimSpace(v[7:])
		}
		if v != "" {
			out[v] = true
		}
	}
	for name, value := range id.AuthHeaders {
		if authShaped(name) {
			add(value)
		}
	}
	for _, value := range id.Cookies {
		add(value)
	}
	return out
}

// sharedCredential reports whether both identities
// present the same credential value under any
// auth-shaped header or cookie name, in any Bearer
// spelling: the accessed-as replay would really be
// the owner, manufacturing proof.
func sharedCredential(a, b models.Identity) bool {
	bValues := credentialValues(b)
	for v := range credentialValues(a) {
		if bValues[v] {
			return true
		}
	}
	return false
}

// sameObjectTarget reports whether two URLs address
// the same object: same scheme+host and paths equal
// or parent/child at a segment boundary.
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
	pa := strings.TrimSuffix(ua.Path, "/")
	pb := strings.TrimSuffix(ub.Path, "/")
	if pa == pb {
		return true
	}
	return strings.HasPrefix(pb, pa+"/") || strings.HasPrefix(pa, pb+"/")
}

// bodyAddressesObject covers the GraphQL shape: REST
// read /notes/g1, mutation POST /graphql with the
// object ID in the body. The ID is the read path's
// last segment and must appear in the write body —
// an unbound GraphQL mutation naming another object
// still refuses.
func bodyAddressesObject(readURL string, leg models.Exchange) bool {
	ua, errA := url.Parse(readURL)
	ub, errB := url.Parse(leg.URL)
	if errA != nil || errB != nil ||
		!strings.EqualFold(ua.Host, ub.Host) {
		return false
	}
	parts := strings.Split(strings.Trim(ua.Path, "/"), "/")
	if len(parts) == 0 {
		return false
	}
	id := parts[len(parts)-1]
	if len(id) < 2 {
		return false
	}
	return strings.Contains(leg.RequestBody, id)
}
