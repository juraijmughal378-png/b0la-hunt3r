package oracle

// Write/delete BOLA judging via state verification
// (Kimi review 2026-12-14: the marker-in-response oracle
// is blind to B deleting or overwriting A's object —
// the response carries no marker, the object is just
// gone or changed). The proof is the owner's own view
// before vs after B's write:
//
//	CONFIRMED     pre-state had the canary object, B's
//	              write replay ran, post-state (as A)
//	              shows it deleted or its content/marker
//	              altered. Deterministic: state changed
//	              under another identity's write.
//	NOT_CONFIRMED post-state identical to pre-state
//	              (canonical hash equal, marker intact).
//	INCONCLUSIVE  anything ambiguous: pre-state missing
//	              or markerless (nothing to prove with),
//	              transport/5xx on any leg, post-state
//	              unreadable, or a change explainable by
//	              volatile fields only.
//
// Only canary objects may ever be write targets; the
// orchestration layer (stateverify) enforces that before
// any traffic. This file only judges snapshots.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Write rules.
const (
	RuleStateDeleted   = "state_deleted_by_other"
	RuleStateAltered   = "state_altered_by_other"
	RuleStateUnchanged = "state_unchanged"
	RuleStateAmbiguous = "state_ambiguous"
	RuleNoPreState     = "no_canary_pre_state"
)

// volatileKeys change on ordinary reads/writes without
// any access-control meaning; they are stripped before
// hashing so a timestamp bump alone never confirms.
var volatileKeys = map[string]bool{
	"updated_at": true, "updatedAt": true, "modified_at": true,
	"last_modified": true, "lastModified": true, "etag": true,
	"version": true, "_version": true, "rev": true, "_rev": true,
	"request_id": true, "requestId": true, "trace_id": true,
	"server_time": true, "timestamp": true,
	// Soft-delete timestamps are judged by the explicit
	// SoftDeleted check, not by hash change: a null
	// deleted_at appearing must never confirm.
	"deleted_at": true, "deletedAt": true,
}

// Snapshot is the owner's view of the canary object at
// one moment. Hash is over the canonicalised body
// (volatile keys stripped, markers hashed) — raw marker
// and raw body never need to leave the process.
type Snapshot struct {
	Exists        bool
	Status        int
	MarkerPresent bool
	MarkerHash    string
	ContentHash   string // canonical, volatile-stripped
	ETag          string
	Version       string
	TransportErr  string
	// SoftDeleted: object still readable but marked
	// deleted (deleted_at set, is_deleted true, or
	// status/state "deleted"). A soft delete is a
	// delete, not a mere alteration.
	SoftDeleted bool
}

// SnapshotFrom builds a Snapshot from an owner read
// result and the expected canary marker.
func SnapshotFrom(res replay.Result, marker string) Snapshot {
	s := Snapshot{Status: res.Exchange.Status, TransportErr: res.TransportErr}
	body := res.Exchange.ResponseBody
	s.Exists = res.TransportErr == "" && res.Exchange.Status >= 200 && res.Exchange.Status < 300 &&
		strings.TrimSpace(body) != ""
	if marker != "" && strings.Contains(body, marker) {
		s.MarkerPresent = true
		s.MarkerHash = canary.Hash(marker)
	}
	s.ContentHash = CanonicalHash(body)
	for _, h := range res.Exchange.ResponseHeaders {
		if !h.Present {
			continue
		}
		switch strings.ToLower(h.Name) {
		case "etag":
			s.ETag = h.Value
		}
	}
	s.Version = jsonStringField(body, "version", "_version", "rev", "_rev")
	s.SoftDeleted = softDeleted(body)
	return s
}

// CanonicalHash hashes a response body deterministically:
// JSON bodies are re-serialised with sorted keys and
// volatile keys removed at every depth, canary markers
// replaced by their hashes; non-JSON bodies hash raw
// (marker-masked).
func CanonicalHash(body string) string {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err == nil {
		raw, err := json.Marshal(stripVolatile(v))
		if err == nil {
			sum := sha256.Sum256([]byte(replay.MaskCanaries(string(raw))))
			return hex.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256([]byte(replay.MaskCanaries(body)))
	return hex.EncodeToString(sum[:])
}

func stripVolatile(v any) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			if !volatileKeys[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		out := make(map[string]any, len(keys))
		for _, k := range keys {
			out[k] = stripVolatile(t[k])
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = stripVolatile(e)
		}
		return out
	default:
		return v
	}
}

func jsonStringField(body string, keys ...string) string {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return ""
	}
	for _, k := range keys {
		switch t := v[k].(type) {
		case string:
			return t
		case float64:
			return fmt.Sprintf("%v", t)
		}
	}
	return ""
}

// WriteInput is everything JudgeWrite may look at.
type WriteInput struct {
	OwnerLabel string
	AccessedAs string
	Method     string // PUT/PATCH/DELETE/POST
	Pre        Snapshot
	Write      replay.Result // B's write replay
	Post       Snapshot      // owner's view after the write
}

// JudgeWrite classifies one write/delete replay by
// pre/post state. A CONFIRMED here is a candidate like
// any other: reportable only after a second clean run
// (ConfirmTwice) — for delete that means re-planting a
// fresh canary, which the orchestration layer owns.
func JudgeWrite(in WriteInput) Decision {
	d := Decision{OwnerLabel: in.OwnerLabel, AccessedAs: in.AccessedAs}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	switch method {
	case "DELETE":
		d.Class = ClassObjectDelete
	case "POST":
		d.Class = ClassStateTransition
	default:
		d.Class = ClassObjectWrite
	}

	if !in.Pre.Exists || !in.Pre.MarkerPresent {
		d.Verdict, d.Rule = Inconclusive, RuleNoPreState
		d.Reason = "pre-state does not show the owner's canary object; write proof has no baseline"
		return d
	}
	d.MarkerHash = in.Pre.MarkerHash
	if in.Write.TransportErr != "" {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		d.Reason = "write replay received no response: " + in.Write.TransportErr
		return d
	}
	if in.Post.TransportErr != "" || in.Post.Status >= 500 {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("post-state unreadable (status %d, err %q); eventual consistency or outage cannot be excluded", in.Post.Status, in.Post.TransportErr)
		return d
	}

	if in.Post.SoftDeleted && in.Post.Exists {
		d.Verdict, d.Rule, d.Class = Confirmed, RuleStateDeleted, ClassObjectDelete
		d.Reason = fmt.Sprintf("%s's %s soft-deleted %s's canary object: owner post-state still readable but marked deleted (hash %s -> %s)",
			in.AccessedAs, method, in.OwnerLabel, shortHash(in.Pre.ContentHash), shortHash(in.Post.ContentHash))
		return d
	}
	postGone := !in.Post.Exists || !in.Post.MarkerPresent
	switch {
	case postGone && (in.Post.Status == 404 || in.Post.Status == 410 || !in.Post.Exists):
		d.Verdict, d.Rule = Confirmed, RuleStateDeleted
		// Class follows the method, not the disappearance:
		// live Juice Shop 2026-12-16, bob's PUT rewrote
		// alice's address and transferred ownership, so the
		// owner read-back refused — a write finding, not a
		// delete. PUT/PATCH keep object_write; DELETE and
		// state-transition POST that remove the object are
		// object_delete.
		if method == "POST" {
			d.Class = ClassObjectDelete
		}
		d.Reason = fmt.Sprintf("%s's %s removed %s's canary object from the owner: owner post-state status %d, marker absent (pre-state hash %s)",
			in.AccessedAs, method, in.OwnerLabel, in.Post.Status, shortHash(in.Pre.ContentHash))
	case postGone:
		// Object still readable but marker stripped/
		// overwritten: content altered under B's write.
		d.Verdict, d.Rule = Confirmed, RuleStateAltered
		d.Reason = fmt.Sprintf("%s's %s altered %s's canary object: marker no longer present in owner post-state (hash %s -> %s)",
			in.AccessedAs, method, in.OwnerLabel, shortHash(in.Pre.ContentHash), shortHash(in.Post.ContentHash))
	case in.Post.ContentHash != in.Pre.ContentHash:
		d.Verdict, d.Rule = Confirmed, RuleStateAltered
		d.Reason = fmt.Sprintf("%s's %s changed %s's canary object content: canonical hash %s -> %s (volatile fields excluded)",
			in.AccessedAs, method, in.OwnerLabel, shortHash(in.Pre.ContentHash), shortHash(in.Post.ContentHash))
	default:
		d.Verdict, d.Rule = NotConfirmed, RuleStateUnchanged
		d.Reason = fmt.Sprintf("owner post-state identical after %s's %s (canonical hash %s, marker intact); write was refused or no-op",
			in.AccessedAs, method, shortHash(in.Pre.ContentHash))
	}
	return d
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// WriteFinding projects a reportable write decision into
// the core Finding model with a class-specific title.
func (d Decision) WriteFinding(endpoint string) (models.Finding, bool) {
	if !d.Reportable || d.Verdict != Confirmed {
		return models.Finding{}, false
	}
	verb := "modified"
	switch d.Class {
	case ClassObjectDelete:
		verb = "deleted"
	case ClassStateTransition:
		verb = "transitioned state of"
	}
	return models.Finding{
		Title:         fmt.Sprintf("BOLA: %s %s %s's private object", d.AccessedAs, verb, d.OwnerLabel),
		OwnerLabel:    d.OwnerLabel,
		AccessedAs:    d.AccessedAs,
		Endpoint:      endpoint,
		Reproductions: d.Reproductions,
	}, true
}

func softDeleted(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	if ts, ok := v["deleted_at"]; ok && ts != nil && ts != "" {
		return true
	}
	if ts, ok := v["deletedAt"]; ok && ts != nil && ts != "" {
		return true
	}
	for _, k := range []string{"is_deleted", "isDeleted", "deleted"} {
		if b, ok := v[k].(bool); ok && b {
			return true
		}
	}
	for _, k := range []string{"status", "state"} {
		if str, ok := v[k].(string); ok {
			switch strings.ToLower(str) {
			case "deleted", "trashed", "archived_deleted":
				return true
			}
		}
	}
	return false
}
