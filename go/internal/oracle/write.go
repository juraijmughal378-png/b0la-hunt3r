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
//	              unreadable, a change explainable by
//	              volatile fields only, or an unchanged
//	              state beside a systematic write-leg
//	              refusal (401/408/429/3xx/5xx) that never
//	              judged authorization.
//
// Only canary objects may ever be write targets; the
// orchestration layer (stateverify) enforces that before
// any traffic. This file only judges snapshots.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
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
	// Read side-effects: the owner's own pre/post reads
	// bump view counters, so they can never prove B
	// changed the object.
	"view_count": true, "viewCount": true, "views": true,
	"read_count": true, "readCount": true,
	"hit_count": true, "hitCount": true,
	"last_accessed_at": true, "lastAccessedAt": true,
	"accessed_at": true, "accessedAt": true,
	"last_seen_at": true, "lastSeenAt": true,
	"last_active_at": true, "lastActiveAt": true,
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
	// MarkerPath: first JSON path (sorted keys) whose
	// string value carries the marker, e.g.
	// "data.streetAddress". A marker that survives only
	// in a different field (echo/audit/volatile) is not
	// the canary field intact.
	MarkerPath   string
	ContentHash  string // canonical, volatile-stripped
	ETag         string
	Version      string
	TransportErr string
	// SoftDeleted: object still readable but marked
	// deleted (deleted_at set, is_deleted true, or
	// status/state "deleted"). A soft delete is a
	// delete, not a mere alteration.
	SoftDeleted bool
	// ObjectNull: the post-state body explicitly says
	// the object is gone while HTTP stays 200 — the
	// GraphQL shape ({"data":{"node":null}}, or
	// data:null with a NOT_FOUND error). Without this,
	// a GraphQL delete judged as mere alteration.
	ObjectNull bool
	// BodyEmpty: 2xx with no body. An empty shell is
	// ambiguous (gone? stripped? soft-error?) and must
	// never confirm a delete on its own.
	BodyEmpty bool
	// GraphQLError: body carries a GraphQL errors[]
	// that is not the explicit NOT_FOUND-null shape.
	// Partial data + errors is a resolver/auth failure
	// shape, not state proof.
	GraphQLError bool
	// ObjectID: id-like field of the object itself
	// (top level or inside a known envelope), "" when
	// the body carries none. A post-state naming a
	// different object is a wrong-object read, not
	// proof about the canary object.
	ObjectID string
	// JSONBody: body is valid JSON. A JSON object
	// pre-state followed by a 2xx non-JSON post-state
	// (login page, HTML error) is a shape change, not
	// state proof.
	JSONBody bool
	// AmbiguousNull: explicit null-ish envelope with
	// no not-found proof ({"data":null} without errors,
	// {"data":{}}, {"data":[]}). Unlike ObjectNull it
	// proves neither deletion nor alteration.
	AmbiguousNull bool
	// SoftError: 2xx error envelope ({"error":...},
	// {"success":false}) with no object id. Marker
	// absence inside a soft error is not alteration.
	SoftError bool
}

// SnapshotFrom builds a Snapshot from an owner read
// result and the expected canary marker.
func SnapshotFrom(res replay.Result, marker string) Snapshot {
	s := Snapshot{Status: res.Exchange.Status, TransportErr: res.TransportErr}
	body := res.Exchange.ResponseBody
	s.BodyEmpty = strings.TrimSpace(body) == ""
	s.Exists = res.TransportErr == "" && res.Exchange.Status >= 200 && res.Exchange.Status < 300 &&
		strings.TrimSpace(body) != ""
	if marker != "" && (strings.Contains(body, marker) || decodedContains(body, marker) ||
		containsValue(body, marker) ||
		(!canary.Valid(marker) &&
			strings.Contains(strings.ToLower(body), strings.ToLower(marker)))) {
		s.MarkerPresent = true
		s.MarkerHash = canary.Hash(marker)
		s.MarkerPath = markerJSONPath(body, marker)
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
	s.SoftDeleted = softDeleted(body, marker)
	s.ObjectNull = objectNull(body)
	s.ObjectID = objectID(body)
	s.JSONBody = strings.TrimSpace(body) != "" && json.Valid([]byte(body))
	s.AmbiguousNull = ambiguousNull(body)
	s.SoftError = softErrorEnvelope(body)
	s.GraphQLError = graphqlError(body) && !(s.ObjectNull && graphqlNotFoundOnly(body))
	return s
}

// CanonicalHash hashes a response body deterministically:
// JSON bodies are re-serialised with sorted keys and
// volatile keys removed at every depth, canary markers
// replaced by their hashes; non-JSON bodies hash raw
// (marker-masked). A marker spelled percent/entity/
// literal-escaped or in a different case masks to the
// same hash as the raw spelling: re-spelling alone is
// not an alteration.
func CanonicalHash(body string) string {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err == nil {
		raw, err := json.Marshal(stripVolatile(v))
		if err == nil {
			sum := sha256.Sum256([]byte(maskMarkerSpellings(string(raw))))
			return hex.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256([]byte(maskMarkerSpellings(body)))
	return hex.EncodeToString(sum[:])
}

// maskMarkerSpellings masks every spelling of a canary
// marker. When a marker is present in any spelling, the
// text is first decoded (percent, HTML entity, literal
// escapes — never '+' to space, which is content) so
// pre/post bodies that differ only in spelling hash
// equal; bodies with no marker keep their exact text.
func maskMarkerSpellings(s string) string {
	if len(s) <= maxDecodeBytes && len(bodyMarkers(s)) > 0 {
		for round := 0; round < 3; round++ {
			dec := s
			if strings.Contains(dec, "%") {
				dec = percentDecode(dec)
			}
			if strings.Contains(dec, "&") && strings.Contains(dec, ";") {
				dec = html.UnescapeString(dec)
			}
			if strings.Contains(dec, `\`) {
				dec = literalUnescape(dec)
			}
			if dec == s {
				break
			}
			s = dec
		}
	}
	return maskCaseVariantMarkers(replay.MaskCanaries(s))
}

// maskCaseVariantMarkers masks upper/mixed-case marker
// spellings to the hash of the canonical lowercase
// marker.
func maskCaseVariantMarkers(s string) string {
	if len(s) > maxDecodeBytes {
		return s
	}
	lower := strings.ToLower(s)
	if lower == s || !strings.Contains(lower, canary.MarkerPrefix) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		j := strings.Index(lower[i:], canary.MarkerPrefix)
		if j < 0 {
			b.WriteString(s[i:])
			break
		}
		start := i + j
		end := start + len(canary.MarkerPrefix) + canary.MarkerEntropyBytes*2
		if end <= len(s) && canary.Valid(lower[start:end]) {
			b.WriteString(s[i:start])
			b.WriteString("canary-sha256:" + canary.Hash(lower[start:end]))
			i = end
			continue
		}
		b.WriteString(s[i : start+len(canary.MarkerPrefix)])
		i = start + len(canary.MarkerPrefix)
	}
	return b.String()
}

func stripVolatile(v any) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			if !isVolatileKey(k) {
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
			return formatJSONNumber(t)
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
	owner := strings.TrimSpace(in.OwnerLabel)
	accessed := strings.TrimSpace(in.AccessedAs)
	d := Decision{OwnerLabel: owner, AccessedAs: accessed}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	// Labels differing only by case/whitespace are the
	// same identity: a self-write must never confirm.
	if owner == "" || accessed == "" || strings.EqualFold(owner, accessed) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "owner and accessed-as must be distinct named identities"
		return d
	}
	switch method {
	case "PUT", "PATCH", "DELETE", "POST":
	default:
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "write method " + method + " is not a state-changing method"
		return d
	}
	switch method {
	case "DELETE":
		d.Class = ClassObjectDelete
	case "POST":
		d.Class = ClassStateTransition
	default:
		d.Class = ClassObjectWrite
	}

	if !in.Pre.Exists || !in.Pre.MarkerPresent ||
		in.Pre.Status < 200 || in.Pre.Status >= 300 {
		// SnapshotFrom only marks a 2xx read as existing;
		// a snapshot claiming existence on a non-2xx status
		// is inconsistent and cannot be a baseline.
		d.Verdict, d.Rule = Inconclusive, RuleNoPreState
		d.Reason = "pre-state does not show the owner's canary object; write proof has no baseline"
		return d
	}
	if in.Pre.Status == 206 || in.Pre.GraphQLError {
		d.Verdict, d.Rule = Inconclusive, RuleNoPreState
		d.Reason = "pre-state is partial (206) or carries GraphQL errors; a partial baseline cannot prove a later change"
		return d
	}
	if in.Pre.ObjectNull || in.Pre.AmbiguousNull || in.Pre.SoftError {
		// Already gone / soft-error before B's write,
		// marker merely echoed in the error text: a
		// gone post-state would prove nothing about B.
		d.Verdict, d.Rule = Inconclusive, RuleNoPreState
		d.Reason = "pre-state already nulls the canary object or is a soft-error envelope; plant a fresh canary before judging a write"
		return d
	}
	if in.Pre.SoftDeleted {
		// Already deleted before B's write: a deleted
		// post-state would prove nothing about B.
		d.Verdict, d.Rule = Inconclusive, RuleNoPreState
		d.Reason = "pre-state canary object is already soft-deleted; plant a fresh canary before judging a delete"
		return d
	}
	d.MarkerHash = in.Pre.MarkerHash
	if in.Write.TransportErr != "" {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		d.Reason = "write replay received no response: " + in.Write.TransportErr
		return d
	}
	// Owner-session / throttling / redirect post-states
	// are systematic, not B's doing: an expired owner
	// token (401), rate limit (408/429) or a bounce to
	// the login page (3xx) repeats identically on the
	// second clean run, so ConfirmTwice cannot rescue
	// it. Never confirm on these.
	if in.Post.Status == 401 || in.Post.Status == 408 || in.Post.Status == 429 ||
		(in.Post.Status >= 300 && in.Post.Status < 400) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("owner post-state status %d (session expiry, throttling or login redirect cannot be excluded); re-authenticate the owner and re-run", in.Post.Status)
		return d
	}
	if in.Post.Status < 200 || (in.Post.BodyEmpty && in.Post.Status >= 200 && in.Post.Status < 300) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("owner post-state status %d with empty/absent body is an ambiguous shell (gone, stripped and soft-error look identical); read the object through a second path", in.Post.Status)
		return d
	}
	if in.Post.Status == 206 {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "owner post-state is partial content (206); a truncated read cannot prove deletion or alteration"
		return d
	}
	if in.Post.GraphQLError {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "owner post-state carries GraphQL errors without an explicit not-found null; resolver/auth failure cannot be excluded"
		return d
	}
	if in.Post.Exists && (in.Post.AmbiguousNull || in.Post.SoftError) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "owner post-state is a null-ish or soft-error envelope without an explicit not-found proof; resolver/auth failure cannot be excluded"
		return d
	}
	if in.Post.Exists && in.Pre.JSONBody && !in.Post.JSONBody {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "owner post-state is 2xx non-JSON after a JSON object pre-state (login/error page shape); session expiry cannot be excluded"
		return d
	}
	if in.Post.Exists && in.Pre.ObjectID != "" && in.Post.ObjectID != "" &&
		in.Pre.ObjectID != in.Post.ObjectID {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("owner post-state names object %q, not the canary object %q; wrong-object read cannot prove a change to the canary", in.Post.ObjectID, in.Pre.ObjectID)
		return d
	}
	if in.Post.TransportErr != "" || in.Post.Status >= 500 {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("post-state unreadable (status %d, err %q); eventual consistency or outage cannot be excluded", in.Post.Status, in.Post.TransportErr)
		return d
	}

	// Status 0 keeps its legacy meaning (Write omitted
	// by older callers); any other sub-200 status is
	// not an accepted write.
	if writeStatusEarly := in.Write.Exchange.Status; (writeStatusEarly >= 300 ||
		(writeStatusEarly != 0 && writeStatusEarly < 200) ||
		writeRefusedBody(in.Write.Exchange.ResponseBody)) &&
		(in.Post.SoftDeleted || in.Post.ObjectNull || !in.Post.Exists ||
			!in.Post.MarkerPresent || in.Post.ContentHash != in.Pre.ContentHash) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("canary state changed but %s's %s was not cleanly accepted (status %d, refusal-shaped body=%v); change is unattributed (redirect/auth/soft-error/background cannot be excluded)", accessed, method, writeStatusEarly, writeRefusedBody(in.Write.Exchange.ResponseBody))
		return d
	}
	if in.Post.SoftDeleted && in.Post.Exists {
		d.Verdict, d.Rule, d.Class = Confirmed, RuleStateDeleted, ClassObjectDelete
		d.Reason = fmt.Sprintf("%s's %s soft-deleted %s's canary object: owner post-state still readable but marked deleted (hash %s -> %s)",
			accessed, method, owner, shortHash(in.Pre.ContentHash), shortHash(in.Post.ContentHash))
		return d
	}
	if in.Post.ObjectNull && !in.Post.MarkerPresent {
		// GraphQL-style explicit null object at HTTP 200.
		d.Verdict, d.Rule = Confirmed, RuleStateDeleted
		if method == "PUT" || method == "PATCH" {
			// A REST update that nulls the object out of
			// the owner's view is a write finding (cf.
			// ownership transfer), not a delete.
			d.Rule = RuleStateAltered
		} else {
			d.Class = ClassObjectDelete
		}
		d.Reason = fmt.Sprintf("%s's %s removed %s's canary object from the owner: post-state body explicitly nulls the object (GraphQL data-null shape, status %d, pre-state hash %s)",
			accessed, method, owner, in.Post.Status, shortHash(in.Pre.ContentHash))
		return d
	}
	postGone := !in.Post.Exists || !in.Post.MarkerPresent
	changed := postGone || in.Post.ContentHash != in.Pre.ContentHash
	writeStatus := in.Write.Exchange.Status
	if !changed && writeStatus == 202 {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("%s's %s was accepted asynchronously (202) and the immediate post-state is unchanged; settle/poll before judging", accessed, method)
		return d
	}
	if !changed && writeStatus >= 200 && writeStatus < 300 &&
		((in.Post.Version != "" && in.Pre.Version != "" && in.Post.Version != in.Pre.Version) ||
			(in.Post.ETag != "" && in.Pre.ETag != "" && in.Post.ETag != in.Pre.ETag)) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("%s's %s was accepted (status %d) and only version/etag moved; the write touched the object but no content change is proven", accessed, method, writeStatus)
		return d
	}
	// Systematic write-leg refusals are not an
	// authorization decision (mirrors the stateverify.Run
	// downgrade, now at the oracle so direct JudgeWrite
	// callers get it too): an expired attacker session
	// (401), throttling (408/429), a login redirect (3xx),
	// a server error (5xx), or a sub-200 non-acceptance
	// leaves the object unchanged without the endpoint
	// ever judging B's right to write it, and each repeats
	// identically on the second clean run — ConfirmTwice
	// would otherwise upgrade two such runs to "confirmed
	// enforced". A genuine authz refusal (403/404/409/
	// 422...) stays NOT_CONFIRMED below: B was
	// authenticated and refused. Status 0 keeps its legacy
	// meaning (Write omitted by older callers).
	if !changed && (writeStatus == 401 || writeStatus == 408 || writeStatus == 429 ||
		(writeStatus >= 300 && writeStatus < 400) || writeStatus >= 500 ||
		(writeStatus != 0 && writeStatus < 200)) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("owner post-state unchanged, but %s's %s was answered %d (session expiry, throttling, login redirect or server error cannot be excluded); the endpoint never judged authorization, so this is not proof of enforcement — re-authenticate/retry and re-run", accessed, method, writeStatus)
		return d
	}
	switch {
	case postGone && !in.Post.Exists && method != "PUT" && method != "PATCH" &&
		in.Post.Status != 404 && in.Post.Status != 410:
		// DELETE/POST: owner access-loss (400/403/405/409…)
		// is not proof of deletion — the object may exist
		// and merely be unreadable. Only 404/410 (above),
		// ObjectNull and SoftDeleted confirm a delete.
		// PUT/PATCH keep the live ownership-transfer
		// shape as an altered/write finding below.
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("owner post-state status %d after %s's %s: access-loss is not proof of deletion; read through a second path or list endpoint", in.Post.Status, accessed, method)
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
		if method == "PUT" || method == "PATCH" {
			d.Rule = RuleStateAltered
		}
		d.Reason = fmt.Sprintf("%s's %s removed %s's canary object from the owner: owner post-state status %d, marker absent (pre-state hash %s)",
			accessed, method, owner, in.Post.Status, shortHash(in.Pre.ContentHash))
	case postGone:
		// Object still readable but marker stripped/
		// overwritten: content altered under B's write.
		d.Verdict, d.Rule = Confirmed, RuleStateAltered
		d.Reason = fmt.Sprintf("%s's %s altered %s's canary object: marker no longer present in owner post-state (hash %s -> %s)",
			accessed, method, owner, shortHash(in.Pre.ContentHash), shortHash(in.Post.ContentHash))
	case in.Pre.MarkerPath != "" && in.Post.MarkerPath != "" &&
		in.Pre.MarkerPath != in.Post.MarkerPath:
		d.Verdict, d.Rule = Confirmed, RuleStateAltered
		d.Reason = fmt.Sprintf("%s's %s moved %s's canary marker from field %s to %s; the canary field itself was altered",
			accessed, method, owner, in.Pre.MarkerPath, in.Post.MarkerPath)
	case in.Post.ContentHash != in.Pre.ContentHash:
		d.Verdict, d.Rule = Confirmed, RuleStateAltered
		d.Reason = fmt.Sprintf("%s's %s changed %s's canary object content: canonical hash %s -> %s (volatile fields excluded)",
			accessed, method, owner, shortHash(in.Pre.ContentHash), shortHash(in.Post.ContentHash))
	default:
		d.Verdict, d.Rule = NotConfirmed, RuleStateUnchanged
		d.Reason = fmt.Sprintf("owner post-state identical after %s's %s (canonical hash %s, marker intact); write was refused or no-op",
			accessed, method, shortHash(in.Pre.ContentHash))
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
	if !reportableFinding(d, ClassObjectWrite, ClassObjectDelete, ClassStateTransition) {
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

// softDeleteWrappers are envelope keys APIs wrap the
// object in ({"data": {...}}, GraphQL included). Only
// these are descended into: a deleted_at on some nested
// child record must not mark the canary object deleted.
var softDeleteWrappers = []string{"data", "result", "object", "item", "record",
	"items", "results", "nodes", "edges", "node"}

func softDeleted(body, marker string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	return softDeletedMap(v, 0, marker)
}

func softDeletedMap(v map[string]any, depth int, marker string) bool {
	for _, k := range []string{"deleted_at", "deletedAt", "deleted_on", "trashed_at"} {
		if ts, ok := v[k]; ok && deletedTimestampSet(ts) {
			return true
		}
	}
	for _, k := range []string{"is_deleted", "isDeleted", "deleted", "is_trashed"} {
		switch t := v[k].(type) {
		case bool:
			if t {
				return true
			}
		case string:
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "true", "1", "yes":
				return true
			}
		case float64:
			if t == 1 {
				return true
			}
		}
	}
	for _, k := range []string{"status", "state"} {
		if str, ok := v[k].(string); ok {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "deleted", "trashed", "archived_deleted",
				"soft_deleted", "soft-deleted", "trash":
				return true
			}
		}
	}
	if depth >= 5 {
		return false
	}
	for _, w := range softDeleteWrappers {
		switch inner := v[w].(type) {
		case map[string]any:
			if softDeletedMap(inner, depth+1, marker) {
				return true
			}
		case []any:
			// List envelope: only the element carrying
			// the marker can mark the canary deleted;
			// a deleted sibling proves nothing.
			for _, e := range inner {
				if em, ok := e.(map[string]any); ok &&
					(marker == "" || valueContainsMarker(em, marker)) &&
					softDeletedMap(em, depth+1, marker) {
					return true
				}
			}
		}
	}
	// GraphQL {"data":{"<field>":{...}}}: descend a
	// sole object-valued data field whatever its name.
	if data, ok := v["data"].(map[string]any); ok {
		var only map[string]any
		count := 0
		for k, val := range data {
			if k == "__typename" {
				continue
			}
			if m, ok := val.(map[string]any); ok {
				only, count = m, count+1
			} else if val != nil {
				count += 2
			}
		}
		if count == 1 && softDeletedMap(only, depth+1, marker) {
			return true
		}
	}
	return false
}

func valueContainsMarker(v any, marker string) bool {
	switch t := v.(type) {
	case string:
		return strings.Contains(t, marker)
	case map[string]any:
		for _, e := range t {
			if valueContainsMarker(e, marker) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if valueContainsMarker(e, marker) {
				return true
			}
		}
	}
	return false
}

// deletedTimestampSet reports whether a deleted_at value
// is a real deletion time: null, empty, false, epoch 0
// and zero-time strings are the not-deleted spellings
// several ORMs emit.
func deletedTimestampSet(ts any) bool {
	switch t := ts.(type) {
	case nil, bool:
		return false
	case float64:
		return t > 0
	case string:
		t = strings.TrimSpace(t)
		switch strings.ToLower(t) {
		case "", "0", "0.0", "null", "none", "false", "n/a", "na", "-":
			return false
		}
		if strings.HasPrefix(t, "0000-") || strings.HasPrefix(t, "0001-01-01") ||
			strings.HasPrefix(t, "1970-01-01") {
			return false
		}
		return true
	}
	return false
}

// objectNull detects the explicit-gone body shapes:
// GraphQL {"data":{"<field>":null}} (every data field
// null) and {"data":null,"errors":[{...NOT_FOUND...}]}.
// An errors-only body without a not-found code is
// ambiguous and returns false — a resolver crash is not
// a delete.
func objectNull(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	data, hasData := v["data"]
	if !hasData {
		return false
	}
	if data == nil {
		return graphqlNotFound(v["errors"])
	}
	m, ok := data.(map[string]any)
	if !ok || len(m) == 0 {
		return false
	}
	fields := 0
	for k, val := range m {
		if k == "__typename" {
			continue // metadata, not a live field
		}
		fields++
		if val != nil {
			return false
		}
	}
	return fields > 0
}

// ambiguousNull detects null-ish envelopes with no
// explicit not-found proof: {"data":null} without
// not-found errors, {"data":{}}, {"data":[]} and
// {"data":[null]}. These are resolver/auth/empty-result
// shells, not state proof in either direction.
func ambiguousNull(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	data, hasData := v["data"]
	if !hasData {
		return false
	}
	switch d := data.(type) {
	case nil:
		errs, ok := v["errors"].([]any)
		return !(ok && len(errs) > 0 && graphqlNotFoundOnly(body))
	case map[string]any:
		for k := range d {
			if k != "__typename" {
				return false
			}
		}
		return true
	case []any:
		for _, e := range d {
			if e != nil {
				return false
			}
		}
		return true
	}
	return false
}

// softErrorEnvelope detects a 2xx error envelope with
// no object id: {"error":...}, {"success":false},
// {"ok":false}. An object representation carrying an
// id (and e.g. "error":null) is not a soft error.
func softErrorEnvelope(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	if _, ok := v["id"]; ok {
		return false
	}
	if _, ok := v["_id"]; ok {
		return false
	}
	for _, k := range []string{"success", "ok"} {
		if b, ok := v[k].(bool); ok && !b {
			return true
		}
	}
	switch e := v["error"].(type) {
	case string:
		return strings.TrimSpace(e) != ""
	case map[string]any:
		return len(e) > 0
	}
	return false
}

// objectID extracts the id-like field of the object
// itself, descending known envelopes and a sole
// GraphQL data field / list element.
func objectID(body string) string {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return ""
	}
	if id := idField(v); id != "" {
		return id
	}
	for _, w := range softDeleteWrappers {
		switch inner := v[w].(type) {
		case map[string]any:
			if id := idField(inner); id != "" {
				return id
			}
			if w == "data" {
				var only map[string]any
				count := 0
				for k, val := range inner {
					if k == "__typename" {
						continue
					}
					if m, ok := val.(map[string]any); ok {
						only, count = m, count+1
					} else if val != nil {
						count += 2
					}
				}
				if count == 1 {
					if id := idField(only); id != "" {
						return id
					}
				}
			}
		case []any:
			if len(inner) == 1 {
				if em, ok := inner[0].(map[string]any); ok {
					if id := idField(em); id != "" {
						return id
					}
				}
			}
		}
	}
	return ""
}

func idField(v map[string]any) string {
	for _, k := range []string{"id", "_id", "uuid", "object_id", "objectId"} {
		switch t := v[k].(type) {
		case string:
			if strings.TrimSpace(t) != "" {
				return t
			}
		case float64:
			return formatJSONNumber(t)
		}
	}
	return ""
}

// graphqlErrorIsNotFound: an explicit error code is
// the machine-readable truth and vetoes the message —
// UNAUTHENTICATED with a "session not found" message
// is an auth failure, not a deleted object. The
// message is consulted only when no code is present.
func graphqlErrorIsNotFound(em map[string]any) bool {
	code := ""
	if ext, ok := em["extensions"].(map[string]any); ok {
		code, _ = ext["code"].(string)
	}
	if strings.TrimSpace(code) == "" {
		code, _ = em["code"].(string)
	}
	if strings.TrimSpace(code) != "" {
		return strings.Contains(strings.ToUpper(code), "NOT_FOUND")
	}
	if msg, ok := em["message"].(string); ok {
		low := strings.ToLower(msg)
		return strings.Contains(low, "not found") || strings.Contains(low, "not_found")
	}
	return false
}

func graphqlNotFound(errorsVal any) bool {
	errs, ok := errorsVal.([]any)
	if !ok {
		return false
	}
	for _, e := range errs {
		if em, ok := e.(map[string]any); ok && graphqlErrorIsNotFound(em) {
			return true
		}
	}
	return false
}

// decodedContains finds the marker inside decoded JSON
// string values, so a \uXXXX-escaped spelling of the
// same marker still counts as present (raw substring
// alone judged it stripped and false-confirmed).
func decodedContains(body, marker string) bool {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	var walk func(any) bool
	walk = func(x any) bool {
		switch t := x.(type) {
		case string:
			return strings.Contains(t, marker)
		case map[string]any:
			for _, e := range t {
				if walk(e) {
					return true
				}
			}
		case []any:
			for _, e := range t {
				if walk(e) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

func graphqlError(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	errs, ok := v["errors"].([]any)
	return ok && len(errs) > 0
}

// graphqlNotFoundOnly: every error is a not-found error
// (the explicit-gone shape). An UNAUTHENTICATED error
// beside a null field is an auth failure, not a delete.
func graphqlNotFoundOnly(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	errs, ok := v["errors"].([]any)
	if !ok || len(errs) == 0 {
		return true
	}
	for _, e := range errs {
		em, ok := e.(map[string]any)
		if !ok || !graphqlErrorIsNotFound(em) {
			return false
		}
	}
	return true
}

// writeRefusedBody: GraphQL errors[] or a REST
// refusal envelope ({"success":false}, {"ok":false},
// {"error":...}, {"status":"error"}, possibly nested
// in a data/result wrapper) in a 200 write response
// is a refusal shape, not an executed write. A normal
// object representation ("error":null, "deleted":false,
// "status":"deleted") is not a refusal.
func writeRefusedBody(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	return writeRefusedMap(v, 0)
}

func writeRefusedMap(v map[string]any, depth int) bool {
	if errs, ok := v["errors"].([]any); ok && len(errs) > 0 {
		return true
	}
	for _, k := range []string{"success", "ok"} {
		if b, ok := v[k].(bool); ok && !b {
			return true
		}
	}
	switch e := v["error"].(type) {
	case string:
		if strings.TrimSpace(e) != "" {
			return true
		}
	case map[string]any:
		if len(e) > 0 {
			return true
		}
	}
	for _, k := range []string{"status", "state"} {
		if str, ok := v[k].(string); ok {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "error", "failed", "failure", "forbidden",
				"unauthorized", "unauthenticated", "denied":
				return true
			}
		}
	}
	if depth >= 3 {
		return false
	}
	for _, w := range []string{"data", "result", "object", "item", "record"} {
		if inner, ok := v[w].(map[string]any); ok && writeRefusedMap(inner, depth+1) {
			return true
		}
	}
	return false
}

// isVolatileKey matches volatile keys case/underscore-
// insensitively (UpdatedAt, lastModifiedAt, traceId…)
// so a timestamp spelling variant cannot confirm.
func isVolatileKey(k string) bool {
	if volatileKeys[k] {
		return true
	}
	norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))
	switch norm {
	case "updatedat", "modifiedat", "lastmodified", "lastmodifiedat",
		"datemodified", "traceid", "correlationid", "requestid",
		"generatedat", "expiresat", "servertime", "timestamp",
		"deletedat", "viewcount", "readcount", "hitcount",
		"lastaccessedat", "accessedat", "lastseenat",
		"lastactiveat", "etag", "version", "rev":
		return true
	}
	return false
}

// markerJSONPath returns the first (sorted-key) JSON
// path whose string value contains marker, or "" for
// non-JSON bodies / marker in a key only.
func markerJSONPath(body, marker string) string {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return ""
	}
	var walk func(v any, path string) string
	walk = func(v any, path string) string {
		switch t := v.(type) {
		case string:
			if strings.Contains(t, marker) || containsValue(t, marker) ||
				strings.Contains(strings.ToLower(t), strings.ToLower(marker)) {
				return path
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				next := k
				if path != "" {
					next = path + "." + k
				}
				if found := walk(t[k], next); found != "" {
					return found
				}
			}
		case []any:
			for i, e := range t {
				if found := walk(e, fmt.Sprintf("%s[%d]", path, i)); found != "" {
					return found
				}
			}
		}
		return ""
	}
	return walk(v, "")
}
