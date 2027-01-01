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
	"io"
	"net/url"
	"sort"
	"strconv"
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
	// Any refusal shape counts (lane A): a nested or
	// status/code/message-spelled envelope, a login
	// page/redirect, or a plain-text refusal beside the
	// marker is still a refusal shell, and its hash
	// differing from the pre-state proves no alteration.
	SoftError bool
	// PublicAccess: the marker-bearing object declares
	// itself public (visibility public, is_public,
	// shared with everyone). B writing it is legitimate
	// access, not BOLA (see shared.go).
	PublicAccess bool
	// PublicWriteAccess: the public grant is
	// write-capable or capability-unstated. An
	// explicitly read-only public form (public_read,
	// viewers:["everyone"]) sets PublicAccess alone;
	// deleting such an object still confirms (lane AX
	// 2026-12-24). Legacy snapshots with PublicAccess
	// and no SharingKnown keep the old meaning.
	PublicWriteAccess bool
	// SharedWithHashes: SHA-256 of each normalised
	// identity the marker-bearing object declares
	// itself shared with. Names are hashed because a
	// sharing list can carry emails and snapshots
	// travel into evidence packs.
	SharedWithHashes []string
	// SharedWriteWithHashes: subset of SharedWithHashes
	// whose grant is not explicitly read-only. A viewer
	// share legitimises a read, not a delete.
	SharedWriteWithHashes []string
	// DeniedWithHashes: identities the object explicitly
	// denies/blocks; a veto over public/shared grants.
	DeniedWithHashes []string
	// SharingKnown: SnapshotFrom parsed the sharing
	// declaration, so an empty SharedWriteWithHashes
	// beside a non-empty SharedWithHashes means
	// read-only, not a legacy snapshot that predates
	// capability tracking.
	SharingKnown bool
	// AuthChallenge: the read carried a
	// WWW-Authenticate challenge whatever its status
	// claimed — a systematic session refusal, not
	// state proof in either direction.
	AuthChallenge bool
	// AmbiguousBody: the body is parser-ambiguous JSON
	// (duplicate object keys or trailing data after the
	// first document): first-wins and last-wins readers
	// disagree about the state it shows, so it can prove
	// neither a baseline nor a change (lane V second
	// pass, 2026-12-29).
	AmbiguousBody bool
	// SystematicRefusal: the body is a systematic
	// refusal shape (session/token expiry, throttling,
	// login bounce) whatever its status claimed. A
	// non-2xx owner post-state wearing one (403
	// "session expired", 404 "token has expired") is
	// the owner's session failing, not B deleting or
	// transferring the object (review 2026-12-26; the
	// SoftError guard only covered existing post-states).
	SystematicRefusal bool
}

// SharedWith reports whether the snapshot's object
// declares itself shared with label.
func (s Snapshot) SharedWith(label string) bool {
	return hashListed(s.SharedWithHashes, label)
}

// SharedWriteWith reports whether the snapshot's object
// declares a write-capable (or capability-unstated)
// share with label. Legacy snapshots carrying only
// SharedWithHashes keep their old meaning.
func (s Snapshot) SharedWriteWith(label string) bool {
	if hashListed(s.SharedWriteWithHashes, label) {
		return true
	}
	return !s.SharingKnown && s.SharedWith(label)
}

// PublicWrite reports whether the snapshot's public
// grant legitimises a write/delete: write-capable or
// capability-unstated. An explicitly read-only public
// form (PublicAccess alone, SharingKnown) does not.
// Legacy snapshots with PublicAccess and no
// SharingKnown keep the old meaning. Every write-path
// consumer must use this, not PublicAccess directly,
// or public-read objects are downgraded before the
// oracle can judge them (lane BH 2026-12-24).
func (s Snapshot) PublicWrite() bool {
	return s.PublicWriteAccess ||
		(!s.SharingKnown && s.PublicAccess)
}

// DeniedFor reports whether the snapshot's object
// explicitly denies label (or everyone).
func (s Snapshot) DeniedFor(label string) bool {
	return hashListed(s.DeniedWithHashes, label) ||
		hashListed(s.DeniedWithHashes, "*")
}

func hashListed(hashes []string, label string) bool {
	if strings.TrimSpace(label) == "" {
		return false
	}
	h := sharingNameHash(label)
	for _, x := range hashes {
		if x == h {
			return true
		}
	}
	return false
}

// SnapshotFrom builds a Snapshot from an owner read
// result and the expected canary marker.
func SnapshotFrom(res replay.Result, marker string) Snapshot {
	s := Snapshot{Status: res.Exchange.Status, TransportErr: res.TransportErr}
	body := decodeUTF16View(res.Exchange.ResponseBody)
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
	s.AmbiguousBody = jsonAmbiguousBody(body)
	s.Version = jsonStringField(body, "version", "_version", "rev", "_rev")
	s.SoftDeleted = softDeleted(body, marker)
	s.ObjectNull = objectNull(body)
	s.ObjectID = objectID(body)
	s.JSONBody = strings.TrimSpace(body) != "" && json.Valid([]byte(body))
	s.AmbiguousNull = ambiguousNull(body)
	// The explicit GraphQL not-found null is a delete
	// proof, not a refusal shell, however error-shaped
	// its errors[] looks.
	s.SoftError = (softErrorEnvelope(body) || writeRefusalShape(body)) &&
		!(s.ObjectNull && graphqlNotFoundOnly(body))
	s.GraphQLError = graphqlError(body) && !(s.ObjectNull && graphqlNotFoundOnly(body))
	s.AuthChallenge = writeAuthChallenge(res.Exchange.ResponseHeaders)
	s.SystematicRefusal = systematicWriteRefusalBody(body) &&
		!(s.ObjectNull && graphqlNotFoundOnly(body))
	if s.MarkerPresent {
		decl := sharingForNeedle(body, marker)
		s.SharingKnown = true
		s.PublicAccess = decl.Public
		s.PublicWriteAccess = decl.PublicWrite
		for _, name := range decl.Names {
			s.SharedWithHashes = append(s.SharedWithHashes, sharingNameHash(name))
		}
		for _, name := range decl.WriteNames {
			s.SharedWriteWithHashes = append(s.SharedWriteWithHashes, sharingNameHash(name))
		}
		for _, name := range decl.Denied {
			s.DeniedWithHashes = append(s.DeniedWithHashes, sharingNameHash(name))
		}
	}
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
	body = decodeUTF16View(body)
	// Parser-ambiguous JSON hashes raw: canonicalising
	// through a last-wins decode would erase the first
	// duplicate value, so two states a first-wins
	// reader tells apart would hash equal (lane V
	// second pass, 2026-12-29).
	if !jsonAmbiguousBody(body) {
		var v any
		// UseNumber (review 2026-12-27): float64 collapses
		// snowflake IDs above 2^53, so swapping an object for
		// its neighbour hashed identical.
		dec := json.NewDecoder(strings.NewReader(stripJSONBOM(body)))
		dec.UseNumber()
		if err := dec.Decode(&v); err == nil && !dec.More() {
			raw, err := json.Marshal(stripVolatile(v))
			if err == nil {
				sum := sha256.Sum256([]byte(maskMarkerSpellings(string(raw))))
				return hex.EncodeToString(sum[:])
			}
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
	// Fast path (speed lane 2026-12-25): with no
	// case-variant marker prefix, or no ASCII uppercase
	// at all, the fold below returns s unchanged — skip
	// its two full-body copies. The prefix is lowercase
	// ASCII, so it occurs in the ASCII-folded copy iff
	// it occurs in s under ASCII folding.
	if !containsMarkerPrefixFold(s) {
		return s
	}
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	// ASCII-only fold: the marker alphabet is ASCII, and
	// strings.ToLower does not preserve byte length
	// (U+023A expands 2->3 bytes, U+212A shrinks 3->1),
	// so offsets found in a Unicode-lowercased copy do
	// not index s — behind enough such runes they slice
	// out of range and panic on a hostile body (wave8C).
	folded := []byte(s)
	for i, c := range folded {
		if c >= 'A' && c <= 'Z' {
			folded[i] = c + ('a' - 'A')
		}
	}
	lower := string(folded)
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

// containsMarkerPrefixFold reports whether s contains
// the canary marker prefix under ASCII case folding. It
// gates the strings.ToLower scans in bodyMarkers /
// encodedTokenMarkers / maskCaseVariantMarkers: a marker
// in ToLower(s) needs its prefix there, and the only
// non-ASCII runes Go lowercases to ASCII are U+0130->i
// and U+212A->k (verified exhaustively over all runes,
// speed lane 2026-12-25) — neither letter occurs in the
// prefix or in hex entropy, and invalid UTF-8 lowercases
// to U+FFFD. So a lowered marker's bytes all came from
// contiguous ASCII bytes of s, i.e. this gate is exact:
// false proves ToLower(s) holds no marker.
func containsMarkerPrefixFold(s string) bool {
	prefix := canary.MarkerPrefix
	for i := 0; i+len(prefix) <= len(s); {
		j := strings.IndexAny(s[i:], "bB")
		if j < 0 || i+j+len(prefix) > len(s) {
			return false
		}
		start := i + j
		match := true
		for k := 1; k < len(prefix); k++ {
			c := s[start+k]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != prefix[k] {
				match = false
				break
			}
		}
		if match {
			return true
		}
		i = start + 1
	}
	return false
}

func stripVolatile(v any) any {
	switch t := v.(type) {
	case map[string]any:
		// No key sort: the result is a map and
		// json.Marshal sorts map keys itself.
		out := make(map[string]any, len(t))
		for k, val := range t {
			if !isVolatileKey(k) {
				out[k] = stripVolatile(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = stripVolatile(e)
		}
		return out
	case json.Number:
		// Integer spellings keep exact digits (snowflake
		// IDs); other numbers keep the float64 canonical
		// form hashes already used (1.0 == 1, 1e21 stable).
		s := t.String()
		if !strings.ContainsAny(s, ".eE") {
			return json.RawMessage(s)
		}
		if f, err := t.Float64(); err == nil {
			return f
		}
		return json.RawMessage(s)
	default:
		return v
	}
}

func jsonStringField(body string, keys ...string) string {
	v, ok := decodeJSONObject(body)
	if !ok {
		return ""
	}
	for _, k := range keys {
		switch t := v[k].(type) {
		case string:
			return t
		case json.Number:
			return numberString(t)
		}
	}
	return ""
}

// decodeJSONObject parses a JSON object body with
// UseNumber: snowflake ids above 2^53 must not round
// through float64 into a neighbour identity (review
// 2026-12-28; CanonicalHash and the sharing parse already
// learned this, object-id extraction had not).
func decodeJSONObject(body string) (map[string]any, bool) {
	// Duplicate keys / trailing data: the object's id,
	// version and error shape would depend on the
	// reader, so the body names no object at all here
	// (lane V second pass, 2026-12-29).
	if jsonAmbiguousBody(body) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(stripJSONBOM(body)))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

// numberString renders a JSON number as its identity
// string: integer literals verbatim (exact at any
// magnitude), other spellings in the float64 canonical
// form hashes already used (12.0 == 12).
func numberString(n json.Number) string {
	s := n.String()
	if !strings.ContainsAny(s, ".eE") {
		return s
	}
	if f, err := n.Float64(); err == nil {
		return formatJSONNumber(f)
	}
	return s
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
	if !distinctIdentities(owner, accessed) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "owner and accessed-as must be distinct named identities"
		return d
	}
	if labelHasControls(owner) || labelHasControls(accessed) {
		d.OwnerLabel = sanitizeFieldText(owner)
		d.AccessedAs = sanitizeFieldText(accessed)
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "identity labels carry control characters; the record cannot be judged or safely reported"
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
		in.Pre.Status < 200 || in.Pre.Status >= 300 ||
		in.Pre.TransportErr != "" || in.Pre.BodyEmpty ||
		in.Pre.ContentHash == "" {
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
	if in.Pre.AmbiguousBody {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "owner pre-state body is parser-ambiguous JSON (duplicate keys or trailing data); which object state was served depends on the reader, so it cannot be a write baseline"
		return d
	}
	if in.Pre.AuthChallenge || in.Pre.SystematicRefusal {
		d.Verdict, d.Rule = Inconclusive, RuleNoPreState
		d.Reason = "owner pre-state carried an authentication challenge or systematic refusal shape; a challenged read is not a canary baseline"
		return d
	}
	// Shared-by-design: the canary object declares
	// itself public or shared with B, so B's write is
	// legitimate access however the state moves — and
	// an unchanged state beside it is not proof of
	// enforcement either (lane A; see shared.go).
	if in.Pre.PublicWrite() && !in.Pre.DeniedFor(accessed) {
		d.Verdict, d.Rule = Inconclusive, RulePublicAccess
		d.Reason = "canary object declares itself public in the owner pre-state; a cross-identity write to a public object proves no BOLA"
		return d
	}
	if in.Pre.SharedWriteWith(accessed) && !in.Pre.DeniedFor(accessed) {
		d.Verdict, d.Rule = Inconclusive, RuleSharedBaseline
		d.Reason = fmt.Sprintf("canary object declares itself shared with %s in the owner pre-state; a write by a sharee is legitimate access, not BOLA", accessed)
		return d
	}
	if in.Write.TransportErr != "" {
		d.Verdict, d.Rule = Inconclusive, RuleTransportError
		d.Reason = "write replay received no response: " + in.Write.TransportErr
		return d
	}
	if presented := strings.TrimSpace(in.Write.AccessedAs); presented != "" &&
		!sameIdentity(presented, accessed) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("write replay was presented as %q, not accessed-as %q; identity binding mismatch, no judgement", presented, accessed)
		return d
	}
	// Same binding for the exchange tag and the recorded
	// owner as Judge (wave3 lane A): a write exchange
	// recorded under the owner, or a result naming a
	// different owner, cannot be relabelled into a
	// cross-identity write proof.
	if tagged := strings.TrimSpace(in.Write.Exchange.IdentityLabel); tagged != "" &&
		!sameIdentity(tagged, accessed) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("write exchange was recorded under identity %q, not accessed-as %q; identity binding mismatch, no judgement", tagged, accessed)
		return d
	}
	if recordedOwner := strings.TrimSpace(in.Write.OwnerLabel); recordedOwner != "" &&
		!sameIdentity(recordedOwner, owner) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("write replay record names owner %q, not owner label %q; identity binding mismatch, no judgement", recordedOwner, owner)
		return d
	}
	// The verb binds the same way (lane H 2027-01-01):
	// Method is caller-supplied, and a claimed DELETE
	// over a recorded GET/PUT/HEAD exchange confirmed
	// object_delete — the record never showed the verb
	// the finding names. A recorded method that differs
	// judges only when a method tunnel in the recorded
	// request (override header, _method query/form/JSON
	// carrier) names the claimed verb, which is that
	// verb in effect. No recorded method keeps the
	// legacy claimed-method judging.
	if recorded := strings.ToUpper(strings.TrimSpace(in.Write.Exchange.Method)); recorded != "" &&
		recorded != method && !writeTunnelNamesVerb(in.Write.Exchange, method) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("write replay was recorded as %q, not claimed method %q, and no method tunnel names it; verb binding mismatch, no judgement",
			sanitizeFieldText(recorded), method)
		return d
	}
	// Owner-session / throttling / redirect post-states
	// are systematic, not B's doing: an expired owner
	// token (401), rate limit (408/429) or a bounce to
	// the login page (3xx) repeats identically on the
	// second clean run, so ConfirmTwice cannot rescue
	// it. Never confirm on these.
	if in.Post.AuthChallenge || in.Post.SystematicRefusal ||
		in.Post.Status == 401 || in.Post.Status == 407 || in.Post.Status == 408 ||
		in.Post.Status == 421 || in.Post.Status == 425 || in.Post.Status == 429 ||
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
	// Snapshot consistency: SnapshotFrom marks Exists
	// only for a non-empty 2xx body. A snapshot claiming
	// existence on a 404, absence on a readable 200, or
	// existence with no content hash is not state proof.
	if in.Post.Exists != (in.Post.Status >= 200 && in.Post.Status < 300 && !in.Post.BodyEmpty) ||
		(in.Post.Exists && in.Post.ContentHash == "") {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("owner post-state snapshot is internally inconsistent (exists=%v status=%d bodyEmpty=%v hashPresent=%v); no judgement", in.Post.Exists, in.Post.Status, in.Post.BodyEmpty, in.Post.ContentHash != "")
		return d
	}
	if in.Post.TransportErr != "" || in.Post.Status >= 500 {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("post-state unreadable (status %d, err %q); eventual consistency or outage cannot be excluded", in.Post.Status, in.Post.TransportErr)
		return d
	}
	if in.Post.AmbiguousBody {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = "owner post-state body is parser-ambiguous JSON (duplicate keys or trailing data); which object state was served depends on the reader, so no change is proven"
		return d
	}

	// Status 0 keeps its legacy meaning (Write omitted
	// by older callers); any other sub-200 status is
	// not an accepted write.
	writeRefused := writeRefusalShape(in.Write.Exchange.ResponseBody) ||
		writeAuthChallenge(in.Write.Exchange.ResponseHeaders)
	if writeStatusEarly := in.Write.Exchange.Status; (writeStatusEarly >= 300 ||
		writeStatusEarly == 206 ||
		(writeStatusEarly != 0 && writeStatusEarly < 200) ||
		writeRefused) &&
		(in.Post.SoftDeleted || in.Post.ObjectNull || !in.Post.Exists ||
			!in.Post.MarkerPresent || in.Post.ContentHash != in.Pre.ContentHash) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("canary state changed but %s's %s was not cleanly accepted (status %d, refusal-shaped body=%v); change is unattributed (redirect/auth/soft-error/background cannot be excluded)", accessed, method, writeStatusEarly, writeRefused)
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
	// (401, or a soft-200 session/token-expiry body, a
	// login page/redirect, or a WWW-Authenticate
	// challenge), proxy auth (407), throttling
	// (408/425/429), a misdirected request (421), a login
	// redirect (3xx), a server error (5xx), a partial
	// 206, or a sub-200 non-acceptance leaves the object
	// unchanged without the endpoint ever judging B's
	// right to write it, and each repeats identically on
	// the second clean run — ConfirmTwice would otherwise
	// upgrade two such runs to "confirmed enforced". A
	// genuine authz refusal (403/404/409/422..., or a
	// soft-200 forbidden/permission-denied body) stays
	// NOT_CONFIRMED below: B was authenticated and
	// refused. Status 0 keeps its legacy meaning (Write
	// omitted by older callers).
	if !changed && (systematicRefusalStatus(writeStatus) || writeStatus == 206 ||
		systematicWriteRefusalBody(in.Write.Exchange.ResponseBody) ||
		writeAuthChallenge(in.Write.Exchange.ResponseHeaders)) {
		d.Verdict, d.Rule = Inconclusive, RuleStateAmbiguous
		d.Reason = fmt.Sprintf("owner post-state unchanged, but %s's %s was answered %d with a systematic refusal shape (session expiry, throttling, login redirect/challenge or server error cannot be excluded); the endpoint never judged authorization, so this is not proof of enforcement — re-authenticate/retry and re-run", accessed, method, writeStatus)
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
	if strings.TrimSpace(endpoint) == "" ||
		!reportableFinding(d, ClassObjectWrite, ClassObjectDelete, ClassStateTransition) {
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

// softErrorEnvelope detects a 2xx error envelope:
// {"error":...}, {"success":false}, {"ok":false}, in
// string/boolean spellings. An object representation
// carrying "error":null is not a soft error.
// SoftErrorEnvelope is the exported soft-error check for
// sibling judges (bfla verify read-backs).
func SoftErrorEnvelope(body string) bool { return softErrorEnvelope(body) }

func softErrorEnvelope(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	// An echoed object id does not turn an error envelope
	// into an object representation: {"id":...,"error":
	// "session expired"} is a refusal shape, and marker
	// absence inside it proves no alteration. (A normal
	// representation carries "error":null or no error.)
	for _, k := range []string{"success", "ok"} {
		if falseyValue(v[k]) {
			return true
		}
	}
	return nonEmptyErrorValue(v["error"])
}

// falseyValue matches the false spellings APIs emit for
// success/ok flags: false, 0, "false", "no", "0", and
// the outcome spellings "error"/"failed"/"failure".
func falseyValue(v any) bool {
	switch t := v.(type) {
	case bool:
		return !t
	case float64:
		return t == 0
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "false", "no", "0", "error", "failed", "failure":
			return true
		}
	}
	return false
}

// nonEmptyErrorValue matches error/errors payloads in
// their string, object, array and boolean spellings.
func nonEmptyErrorValue(v any) bool {
	switch e := v.(type) {
	case string:
		return strings.TrimSpace(e) != ""
	case map[string]any:
		return len(e) > 0
	case []any:
		return len(e) > 0
	case bool:
		return e
	}
	return false
}

// objectID extracts the id-like field of the object
// itself, descending known envelopes and a sole
// GraphQL data field / list element.
func objectID(body string) string {
	v, ok := decodeJSONObject(body)
	if !ok {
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
		case json.Number:
			return numberString(t)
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
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return plainTextRefusalBody(body)
	}
	switch t := v.(type) {
	case map[string]any:
		return writeRefusedMap(t, 0)
	case []any:
		// Batch/array envelope: one refusal element is
		// a refusal shape ([{"error":"forbidden"}]).
		for _, e := range t {
			if em, ok := e.(map[string]any); ok && writeRefusedMap(em, 0) {
				return true
			}
		}
	}
	return false
}

// refusalPhrases are the message spellings of a refusal
// with no error/success/status field beside them:
// {"message":"Forbidden"}, {"detail":"Access denied"}
// (FastAPI), plain-text "Permission denied". A success
// message ("deleted", "updated") matches none of them.
var refusalPhrases = []string{
	"forbidden", "permission denied", "access denied",
	"unauthorized", "unauthenticated", "not allowed",
	"not permitted", "login required", "log in required",
	"sign in required", "authentication required",
	"session expired", "token expired", "expired token",
	"invalid token", "rate limit", "too many requests",
	"service unavailable", "internal server error",
	"validation failed", "validation error",
	// Systematic spellings (review 2026-12-23): without
	// these, {"message":"Please log in"} was no refusal
	// at all — unchanged judged enforced, changed
	// confirmed — because the systematic scan is gated
	// on this list.
	"please log in", "please login", "please sign in",
	"please authenticate", "auth required",
	"not logged in", "session timeout", "session timed out",
	"jwt expired", "expired jwt", "credentials expired",
	"token invalid", "missing authorization",
	"authorization header", "captcha", "try again later",
	"quota exceeded", "account locked", "account suspended",
	"csrf token", "xsrf token", "mfa required",
	"two factor", "two-factor", "password expired",
	"bot detected", "verify you are human",
	"request blocked", "temporarily unavailable",
	"slow down",
	// Review 2026-12-26: spellings real APIs emit that
	// matched nothing — DRF credentials-not-provided,
	// "token has/is expired", session-ended/signed-out,
	// too-many-attempts throttling, re-authenticate,
	// OAuth invalid_grant, JWT signature failures.
	// Beside no private data each judged enforcement
	// proven although authorization was never judged.
	"credentials were not provided",
	"credentials not provided", "token has expired",
	"token is expired", "session has ended",
	"session ended", "signed out", "logged out",
	"too many attempts", "re authenticate",
	"reauthenticate", "invalid grant",
	"invalid signature", "signature has expired",
	"signature expired", "jwt malformed",
	"malformed token", "invalid authentication",
	"has expired", "is expired",
}

func refusalPhrase(s string) bool {
	norm := strings.NewReplacer("_", " ", "-", " ").
		Replace(strings.ToLower(s))
	// Compact form catches camelCase/joined spellings
	// ("ExpiredTokenException", "SessionExpired") that
	// the spaced phrases cannot (review 2026-12-26).
	compact := strings.ReplaceAll(norm, " ", "")
	for _, p := range refusalPhrases {
		if strings.Contains(norm, p) ||
			strings.Contains(compact, strings.ReplaceAll(p, " ", "")) {
			return true
		}
	}
	return false
}

// plainTextRefusalBody: a short non-JSON refusal —
// "Forbidden", "403 Forbidden", "Error: permission
// denied", or an XML error document. The length cap
// keeps an object representation that merely mentions
// a refusal phrase in its content from matching: a
// refusal shell is terse.
func plainTextRefusalBody(body string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || len(trimmed) > 4096 {
		return false
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "<") {
		// XML/HTML error document; a login page is
		// already counted by loginPageBody.
		return (strings.Contains(low, "<error") ||
			strings.Contains(low, "<fault")) && refusalPhrase(trimmed)
	}
	if len(trimmed) > 512 {
		return false
	}
	return refusalPhrase(trimmed)
}

func writeRefusedMap(v map[string]any, depth int) bool {
	if nonEmptyErrorValue(v["errors"]) || nonEmptyErrorValue(v["error"]) ||
		nonEmptyErrorValue(v["error_message"]) ||
		nonEmptyErrorValue(v["errorMessage"]) ||
		nonEmptyErrorValue(v["error_msg"]) {
		return true
	}
	// Message-only refusal envelope. The content-key
	// guard keeps an object representation carrying a
	// message field ({"id":1,"body":...,"message":
	// "Forbidden"} as content) from matching on the
	// message alone; a bare {"message":"Forbidden"}
	// has no object in it.
	hasContent := false
	for _, k := range []string{"id", "_id", "uuid", "body",
		"title", "name", "data", "result", "object",
		"item", "record"} {
		if _, present := v[k]; present {
			hasContent = true
			break
		}
	}
	if !hasContent {
		for _, k := range []string{"message", "detail", "msg"} {
			if s, ok := v[k].(string); ok && refusalPhrase(s) {
				return true
			}
		}
	}
	for _, k := range []string{"success", "ok"} {
		if falseyValue(v[k]) {
			return true
		}
	}
	// Explicit refusal flags and error-code fields:
	// {"rejected":true}, {"allowed":false},
	// {"error_code":"FORBIDDEN"} and kin are refusals
	// even with no error/message field beside them.
	// (Downgrading a change beside one to unattributed
	// is the safe direction; a normal representation
	// carries none of these, or their success spellings.)
	if truthyValue(v["rejected"]) {
		return true
	}
	for _, k := range []string{"allowed", "authorized", "permitted"} {
		if _, present := v[k]; present && falseyValue(v[k]) {
			return true
		}
	}
	for _, k := range []string{"error_code", "errorCode", "error_type", "errorType"} {
		if nonEmptyErrorCode(v[k]) {
			return true
		}
	}
	if str, ok := v["code"].(string); ok {
		switch normalizeCode(str) {
		case "FORBIDDEN", "UNAUTHORIZED", "UNAUTHENTICATED",
			"PERMISSION_DENIED", "ACCESS_DENIED", "NOT_FOUND",
			"VALIDATION_ERROR", "RATE_LIMITED",
			"TOO_MANY_REQUESTS", "SESSION_EXPIRED", "TOKEN_EXPIRED",
			"TOO_MANY_ATTEMPTS", "SESSION_ENDED",
			"AUTHENTICATION_REQUIRED", "NOT_AUTHENTICATED",
			"TOKEN_MISSING", "MISSING_TOKEN", "INVALID_GRANT",
			"INVALID_AUTHENTICATION_TOKEN", "EXPIRED_TOKEN",
			"SIGNATURE_EXPIRED", "INVALID_SIGNATURE":
			return true
		}
	}
	for _, k := range []string{"result", "outcome"} {
		if str, ok := v[k].(string); ok {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "error", "failed", "failure", "denied",
				"forbidden", "refused":
				return true
			}
		}
	}
	// Numeric status/code at or above 400 inside a 200
	// envelope is a refusal wearing a success status.
	for _, k := range []string{"status", "code", "status_code", "statusCode"} {
		if f, ok := v[k].(float64); ok && f >= 400 && f <= 599 {
			return true
		}
		if str, ok := v[k].(string); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(str)); err == nil &&
				n >= 400 && n <= 599 {
				return true
			}
		}
	}
	for _, k := range []string{"status", "state"} {
		if str, ok := v[k].(string); ok {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "error", "failed", "failure", "forbidden",
				"unauthorized", "unauthenticated", "denied",
				"refused", "not_allowed", "not allowed",
				"permission_denied", "access_denied":
				return true
			}
		}
	}
	if depth >= 3 {
		return false
	}
	for _, w := range []string{"data", "result", "object", "item", "record",
		"payload", "response", "envelope", "meta", "details"} {
		if inner, ok := v[w].(map[string]any); ok && writeRefusedMap(inner, depth+1) {
			return true
		}
	}
	return false
}

// truthyValue matches the true spellings of a refusal
// flag: true, 1, "true", "yes", "1".
func truthyValue(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case float64:
		return t == 1
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true", "yes", "1":
			return true
		}
	}
	return false
}

// nonEmptyErrorCode: an error_code/error_type field
// carrying anything but its success spellings
// (null, "", 0, "0", "ok", "success", "none").
func nonEmptyErrorCode(v any) bool {
	switch t := v.(type) {
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "", "0", "ok", "success", "none", "null":
			return false
		}
		return true
	case float64:
		return t != 0
	}
	return nonEmptyErrorValue(v)
}

func normalizeCode(s string) string {
	return strings.NewReplacer("-", "_", " ", "_").
		Replace(strings.ToUpper(strings.TrimSpace(s)))
}

// systematicRefusalStatus: statuses that by definition
// never judge authorization — auth/session (401, 407
// proxy-auth), timing/throttling (408, 425 too-early,
// 429), misdirected routing (421), login redirect
// (3xx), server error (5xx+), and sub-200
// non-acceptance. Status 0 keeps its legacy meaning
// (Write omitted by older callers) and is excluded.
func systematicRefusalStatus(status int) bool {
	switch status {
	case 401, 407, 408, 411, 413, 414, 415, 416,
		417, 421, 425, 429, 431:
		// 411/413/414/415/416/417/431 request shape:
		// the replay's shape
		// or account state was refused, authorization
		// was never judged (review 2026-12-23: unchanged
		// beside 413 judged enforced).
		return true
	}
	return (status >= 300 && status < 400) || status >= 500 ||
		(status != 0 && status < 200)
}

// writeAuthChallenge: a WWW-Authenticate response
// header is an authentication challenge whatever the
// status line claims (a soft-200 challenge repeats
// identically on the second clean run).
func writeAuthChallenge(headers []models.HeaderRecord) bool {
	for _, h := range headers {
		if h.Present && strings.EqualFold(strings.TrimSpace(h.Name), "www-authenticate") &&
			strings.TrimSpace(h.Value) != "" {
			return true
		}
	}
	return false
}

// loginPageBody: an HTML login form (password field,
// or a form posting to a login/sign-in path) returned
// for a write is a session bounce, not an executed
// write and not an authorization decision.
func loginPageBody(body string) bool {
	if len(body) > maxDecodeBytes {
		return false
	}
	low := strings.ToLower(body)
	if !strings.Contains(low, "<form") {
		return false
	}
	if strings.Contains(low, `type="password"`) ||
		strings.Contains(low, `type='password'`) ||
		strings.Contains(low, "type=password") ||
		strings.Contains(low, `name="password"`) ||
		strings.Contains(low, `name='password'`) {
		return true
	}
	return strings.Contains(low, `action="/login`) ||
		strings.Contains(low, `action='/login`) ||
		strings.Contains(low, `action="/signin`) ||
		strings.Contains(low, `action="/sign-in`) ||
		strings.Contains(low, `action="/auth/login`)
}

// loginRedirectBody: a JSON envelope redirecting the
// write to a login/sign-in path ({"redirect":"/login"},
// {"redirect_url":".../signin"}) is the soft-200 form
// of a login bounce. A redirect to the object itself
// is a normal write result and does not match.
func loginRedirectBody(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	return loginRedirectMap(v, 0)
}

func loginRedirectMap(v map[string]any, depth int) bool {
	for _, k := range []string{"redirect", "redirect_url", "redirectUrl",
		"redirect_uri", "location", "next"} {
		str, ok := v[k].(string)
		if !ok {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(str))
		// Path only: a ?next=/login query on an object
		// URL is not itself a login bounce.
		if i := strings.IndexAny(low, "?#"); i >= 0 {
			low = low[:i]
		}
		for _, p := range []string{"/login", "/signin", "/sign-in", "/auth/login"} {
			if strings.HasSuffix(low, p) || strings.Contains(low, p+"/") {
				return true
			}
		}
	}
	if depth >= 3 {
		return false
	}
	for _, w := range []string{"data", "result", "object", "item", "record",
		"payload", "response", "envelope"} {
		if inner, ok := v[w].(map[string]any); ok && loginRedirectMap(inner, depth+1) {
			return true
		}
	}
	return false
}

// systematicWriteRefusalBody: a soft-200 refusal body
// whose cause is systematic — session/token expiry,
// unauthenticated, throttling, or a server-side
// failure — rather than a genuine authorization
// decision (forbidden / permission denied / not
// found / validation). Only refusal-shaped bodies are
// scanned, so an object representation merely
// mentioning these words is never reclassified; a
// login page / login redirect counts on its own.
func systematicWriteRefusalBody(body string) bool {
	if loginPageBody(body) || loginRedirectBody(body) {
		return true
	}
	if len(body) > maxDecodeBytes {
		return false
	}
	if !writeRefusedBody(body) {
		// Plain-text systematic shell with no refusal
		// phrase the envelope scan knows ("slow down",
		// "temporarily unavailable"): still
		// session/throttling, never an authz decision.
		// Terse bodies only, as in plainTextRefusalBody.
		// A bare "please sign in" is deliberately not
		// enough: without a login form/challenge it is
		// also the defended-login-page shape.
		trimmed := strings.TrimSpace(body)
		if trimmed == "" || len(trimmed) > 512 ||
			strings.HasPrefix(trimmed, "{") ||
			strings.HasPrefix(trimmed, "[") {
			return false
		}
		norm := strings.NewReplacer("_", " ", "-", " ").
			Replace(strings.ToLower(trimmed))
		for _, phrase := range []string{
			"slow down", "temporarily unavailable",
			"bad gateway", "gateway timeout", "maintenance",
			"proxy authentication", "misdirected", "too early",
		} {
			if strings.Contains(norm, phrase) {
				return true
			}
		}
		return false
	}
	if envelopeSystematicCode(body) {
		return true
	}
	norm := strings.NewReplacer("_", " ", "-", " ").
		Replace(strings.ToLower(body))
	compact := strings.ReplaceAll(norm, " ", "")
	for _, phrase := range []string{
		"unauthenticated", "unauthorized",
		"authentication required", "auth required",
		"not authenticated", "login required",
		"log in required", "sign in required",
		"please log in", "please login", "please sign in",
		"session expired", "session expiry",
		"token expired", "expired token",
		"invalid token", "token invalid",
		"proxy authentication",
		"rate limit", "too many requests", "throttl",
		"slow down", "too early", "misdirected",
		"service unavailable", "temporarily unavailable",
		"bad gateway", "gateway timeout",
		"internal server error", "server error",
		"maintenance",
		"please authenticate", "not logged in",
		"session timeout", "session timed out",
		"jwt expired", "expired jwt", "credentials expired",
		"missing authorization", "authorization header",
		"captcha", "try again later", "quota exceeded",
		"account locked", "account suspended",
		"csrf", "xsrf", "mfa required", "two factor",
		"two-factor", "password expired", "bot detected",
		"verify you are human", "request blocked",
		"ip not allowed", "not in allowlist",
		"challenge required",
		// Review 2026-12-26 spellings (see refusalPhrases).
		"credentials were not provided",
		"credentials not provided", "token has expired",
		"token is expired", "session has ended",
		"session ended", "signed out", "logged out",
		"too many attempts", "re authenticate",
		"reauthenticate", "invalid grant",
		"invalid signature", "signature has expired",
		"signature expired", "jwt malformed",
		"malformed token", "invalid authentication",
		"has expired", "is expired",
	} {
		if strings.Contains(norm, phrase) ||
			strings.Contains(compact, strings.ReplaceAll(phrase, " ", "")) {
			return true
		}
	}
	return false
}

// envelopeSystematicCode: a status/code/error_code
// field inside a refusal envelope carrying a
// systematic status ({"status":401} at HTTP 200) or
// code (UNAUTHENTICATED, RATE_LIMITED, ...) — the
// envelope's own status is the refusal's cause, even
// when its message is terse.
func envelopeSystematicCode(body string) bool {
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return false
	}
	return envelopeSystematicCodeMap(v, 0)
}

func envelopeStatusSystematic(n int) bool {
	return n == 206 || (n >= 300 && systematicRefusalStatus(n))
}

func envelopeSystematicCodeMap(v map[string]any, depth int) bool {
	for _, k := range []string{"status", "code", "status_code", "statusCode",
		"error_code", "errorCode"} {
		switch t := v[k].(type) {
		case float64:
			// Envelope codes below 300 are application
			// error codes, not HTTP statuses.
			if float64(int(t)) == t && envelopeStatusSystematic(int(t)) {
				return true
			}
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
				if envelopeStatusSystematic(n) {
					return true
				}
				continue
			}
			switch normalizeCode(t) {
			case "UNAUTHENTICATED", "UNAUTHORIZED", "RATE_LIMITED",
				"TOO_MANY_REQUESTS", "SESSION_EXPIRED",
				"TOKEN_EXPIRED", "SERVICE_UNAVAILABLE",
				"AUTH_REQUIRED", "LOGIN_REQUIRED",
				"AUTHENTICATION_ERROR", "AUTHENTICATION_FAILED",
				"TOKEN_INVALID", "INVALID_TOKEN",
				"SESSION_TIMEOUT", "CAPTCHA_REQUIRED",
				"CSRF_TOKEN_MISMATCH", "ACCOUNT_LOCKED",
				"QUOTA_EXCEEDED", "THROTTLED",
				"TOO_MANY_ATTEMPTS", "SESSION_ENDED",
				"AUTHENTICATION_REQUIRED", "NOT_AUTHENTICATED",
				"TOKEN_MISSING", "MISSING_TOKEN", "INVALID_GRANT",
				"INVALID_AUTHENTICATION_TOKEN", "EXPIRED_TOKEN",
				"SIGNATURE_EXPIRED", "INVALID_SIGNATURE":
				return true
			}
		}
	}
	if depth >= 5 {
		return false
	}
	for key, val := range v {
		switch inner := val.(type) {
		case map[string]any:
			if envelopeSystematicCodeMap(inner, depth+1) {
				return true
			}
		case []any:
			// GraphQL errors[]: extensions.code lives
			// one level down each element.
			if key == "errors" {
				for _, e := range inner {
					if em, ok := e.(map[string]any); ok &&
						envelopeSystematicCodeMap(em, depth+1) {
						return true
					}
				}
			}
		}
	}
	return false
}

// writeRefusalShape: any refusal-shaped write body —
// a refusal envelope, a login page, or a login
// redirect. Beside a changed state every one of these
// leaves the change unattributed.
func writeRefusalShape(body string) bool {
	return writeRefusedBody(body) || loginPageBody(body) ||
		loginRedirectBody(body)
}

// isVolatileKey matches volatile keys case/underscore-
// insensitively (UpdatedAt, lastModifiedAt, traceId…)
// so a timestamp spelling variant cannot confirm.
// volatileKeyNorm strips _/- after lowercasing. Hoisted:
// building a Replacer per key was ~15% of CanonicalHash
// alloc space (speed lane 2026-12-25). A Replacer is
// safe for concurrent use.
var volatileKeyNorm = strings.NewReplacer("_", "", "-", "")

func isVolatileKey(k string) bool {
	if volatileKeys[k] {
		return true
	}
	// Fast path: a key already lowercase ASCII with no
	// _/- normalises to itself.
	norm := k
	for i := 0; i < len(k); i++ {
		if c := k[i]; c >= 0x80 || (c >= 'A' && c <= 'Z') || c == '_' || c == '-' {
			norm = volatileKeyNorm.Replace(strings.ToLower(k))
			break
		}
	}
	switch norm {
	case "updatedat", "modifiedat", "lastmodified", "lastmodifiedat",
		"datemodified", "traceid", "correlationid", "requestid",
		"generatedat", "expiresat", "servertime", "timestamp",
		"deletedat", "viewcount", "readcount", "hitcount",
		"lastaccessedat", "accessedat", "lastseenat",
		"lastactiveat", "etag", "version", "rev",
		// Timing/meta fields that move on every read:
		// response_time_ms, processing_time, elapsed_ms,
		// current_time, fetched_at and kin can never prove
		// B changed the object.
		"responsetime", "responsetimems", "processingtime",
		"processingtimems", "elapsed", "elapsedms", "tookms",
		"requesttime", "currenttime", "fetchedat", "syncedat",
		"checkedat", "polledat", "heartbeatat", "lastpingat":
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
				// Same redaction as MarkerFieldPath: a key
				// can itself be private data (review
				// 2026-12-30).
				next := "[*]"
				if safeFieldName(k) {
					next = k
				}
				if path != "" {
					next = pathSegment(path, k)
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

// writeTunnelNamesVerb reports whether the recorded
// request carries a method tunnel naming verb: an
// override header (X-HTTP-Method-Override and kin), a
// _method-style query or form carrier, a top-level JSON
// carrier field, or a multipart carrier field. Carrier
// names fold case and -_. separators (dot-spelled and
// PHP-mangled names are the same carrier to the servers
// that honour them); the value must name the verb
// exactly (a comma-folded repetition of it counts, a
// mixed list is ambiguous and binds nothing).
func writeTunnelNamesVerb(ex models.Exchange, verb string) bool {
	carrier := func(name string) bool {
		switch foldCarrierName(name) {
		case "method", "httpmethod", "xhttpmethod",
			"xhttpmethodoverride", "methodoverride",
			"xmethodoverride", "forwardedmethod",
			"xforwardedmethod":
			return true
		}
		return false
	}
	// Every carrier present must name the claimed verb:
	// conflicting carriers (query says PUT, header says
	// DELETE) leave which verb the server honoured
	// unknowable offline, so neither binds (lane H).
	found := false
	agree := true
	note := func(value string) {
		found = true
		for _, part := range strings.Split(value, ",") {
			if strings.ToUpper(strings.Trim(strings.TrimSpace(part), `"'`)) != verb {
				agree = false
			}
		}
	}
	for _, h := range ex.RequestHeaders {
		if h.Present && carrier(h.Name) {
			note(h.Value)
		}
	}
	if u, err := url.Parse(ex.URL); err == nil {
		for key, values := range u.Query() {
			if !carrier(key) {
				continue
			}
			for _, v := range values {
				note(v)
			}
		}
	}
	body := ex.RequestBody
	if body != "" {
		if form, err := url.ParseQuery(body); err == nil {
			for key, values := range form {
				if !carrier(key) {
					continue
				}
				for _, v := range values {
					note(v)
				}
			}
		}
		var obj map[string]any
		if json.Unmarshal([]byte(body), &obj) == nil {
			for key, v := range obj {
				if str, ok := v.(string); ok && carrier(key) {
					note(str)
				}
			}
		}
		// Multipart carrier field: name="_method" then
		// the field value after the blank line.
		for _, key := range []string{"_method", "method", "http_method"} {
			needle := `name="` + key + `"`
			i := strings.Index(body, needle)
			if i < 0 {
				continue
			}
			rest := body[i+len(needle):]
			if j := strings.Index(rest, "\r\n\r\n"); j >= 0 {
				rest = rest[j+4:]
			} else if j := strings.Index(rest, "\n\n"); j >= 0 {
				rest = rest[j+2:]
			} else {
				continue
			}
			if j := strings.IndexAny(rest, "\r\n"); j >= 0 {
				rest = rest[:j]
			}
			note(rest)
		}
	}
	return found && agree
}

// foldCarrierName lower-cases a carrier name and drops
// the separators servers fold (-, _, ., space), so
// "_method", "http.method" and "X-HTTP-Method-Override"
// compare as the carriers they are.
func foldCarrierName(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		}
		return -1
	}, strings.TrimSpace(name))
}
