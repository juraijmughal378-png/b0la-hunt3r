package oracle

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Markerless delete judging (2026-12-21). Some owned
// objects carry no plantable marker text — a Juice Shop
// basket item is the live example: bob's DELETE removed
// alice's basket item twice, proven by owner read-back,
// but verify-write's marker oracle cannot judge it.
//
// The proof shape here is composite object identity
// plus a surviving control, read through the owner's
// own list/object view:
//
//   - ObjectToken: a composite JSON fragment naming the
//     object in the owner pre-state (e.g.
//     `"BasketItem":{"id":12,"BasketId":14`), long and
//     digit-bearing enough not to collide;
//   - ControlToken: a sibling object fragment that must
//     survive in the post-state, proving the owner view
//     itself still works (session/list not broken);
//   - CONFIRMED only when pre has both, the write was
//     cleanly accepted (2xx, no refusal body), and post
//     has the control but not the object;
//   - systematic refusals and unattributed changes are
//     INCONCLUSIVE, mirroring JudgeWrite.
//
// This judges snapshots only. Orchestration (owned
// fresh objects, scope, second clean run with a fresh
// object) stays with the caller, exactly as JudgeWrite
// leaves canary enforcement to stateverify.
type MarkerlessDeleteInput struct {
	OwnerLabel   string
	AccessedAs   string
	ObjectToken  string
	ControlToken string
	PreStatus    int
	PreBody      string
	WriteStatus  int
	WriteBody    string
	PostStatus   int
	PostBody     string
}

// tokenOccurrences returns the start offsets of token in
// body (both whitespace-stripped, so pretty-printed JSON
// matches a compact token) at value boundaries: an
// alphanumeric token edge must not be extended by an
// adjacent alphanumeric/_/- character, nor a numeric edge
// by a decimal tail (BasketId:14 inside BasketId:14.5 or
// 145 is a different value, not the token surviving).
func tokenOccurrences(body, token string) []int {
	strip := func(s string) string {
		return strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\n', '\r':
				return -1
			}
			return r
		}, s)
	}
	b, t := strip(body), strip(token)
	if t == "" {
		return nil
	}
	isWord := func(c byte) bool {
		return c == '_' || c == '-' ||
			(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z')
	}
	var out []int
	for from := 0; from+len(t) <= len(b); {
		idx := strings.Index(b[from:], t)
		if idx < 0 {
			break
		}
		start := from + idx
		end := start + len(t)
		beforeBad := start > 0 && isWord(t[0]) &&
			(isWord(b[start-1]) ||
				(b[start-1] == '.' && start > 1 && b[start-2] >= '0' && b[start-2] <= '9'))
		afterBad := end < len(b) && isWord(t[len(t)-1]) &&
			(isWord(b[end]) ||
				(b[end] == '.' && end+1 < len(b) && b[end+1] >= '0' && b[end+1] <= '9'))
		if beforeBad || afterBad {
			from = start + 1
			continue
		}
		out = append(out, start)
		from = end
	}
	return out
}

func tokenPresent(body, token string) bool {
	return tokenCount(body, token) > 0
}

var tokenFieldRe = regexp.MustCompile(`"([^"]+)"\s*:\s*("[^"]*"|-?[0-9]+(?:\.[0-9]+)?|true|false)`)

// semanticTokenCount counts JSON objects in body carrying
// every field the token names, whatever the key order or
// extra fields between them (review 2026-12-27: a key
// reorder broke the contiguous fragment and a live object
// read as deleted). -1 when the token/body do not parse
// into fields/JSON, so callers fall back to text matching.
func semanticTokenCount(body, token string) int {
	objects, ok := semanticTokenObjects(body, token)
	if !ok {
		return -1
	}
	return len(objects)
}

// semanticTokenSoftDeleted reports whether an object the
// token names carries a soft-delete marker on its own
// fields (deleted_at set, is_deleted true, status
// "deleted" — the JudgeWrite spellings). Review
// 2026-12-28: markerless judging ignored soft deletes, so
// a row surviving with deleted_at set judged NOT_CONFIRMED
// and an already-soft-deleted pre-state could confirm.
func semanticTokenSoftDeleted(body, token string) bool {
	objects, ok := semanticTokenObjects(body, token)
	if !ok {
		return false
	}
	for _, obj := range objects {
		// Depth cap reached: softDeletedMap checks the
		// object's own fields without descending into
		// wrapper children, whose deletion is not this
		// object's.
		if softDeletedMap(obj, 5, "") {
			return true
		}
	}
	return false
}

func semanticTokenObjects(body, token string) ([]map[string]any, bool) {
	matches := tokenFieldRe.FindAllStringSubmatch(token, -1)
	if len(matches) < 2 {
		return nil, false
	}
	// Identity fields only when at least two are named:
	// mutable fields (quantity/status/price) changing
	// must not read as deletion, and key order must not
	// matter. With fewer than two identity fields the
	// semantic match would be too weak — text fallback.
	want := map[string]string{}
	for _, m := range matches {
		k := m[1]
		// Identity-shaped keys only, the GraphQL
		// binder's classification (wave 9): a bare
		// "id" suffix also matches mutable flags
		// (valid, paid), whose flip on a surviving
		// object read as a deletion.
		if isGraphQLIDKey(k) {
			want[k] = strings.Trim(m[2], `"`)
		}
	}
	if len(want) < 2 {
		return nil, false
	}
	if jsonAmbiguousBody(body) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(stripJSONBOM(body)))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	var objects []map[string]any
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			ok := true
			for k, wv := range want {
				got, present := t[k]
				if !present {
					ok = false
					break
				}
				var gs string
				switch g := got.(type) {
				case string:
					gs = g
				case json.Number:
					gs = g.String()
				case bool:
					if g {
						gs = "true"
					} else {
						gs = "false"
					}
				default:
					ok = false
				}
				if !ok || gs != wv {
					ok = false
					break
				}
			}
			if ok {
				objects = append(objects, t)
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(root)
	return objects, true
}

func strongObjectToken(token string) bool {
	token = strings.TrimSpace(token)
	if len(token) < 20 {
		return false
	}
	// Identity + scope binding: an explicit id field
	// and at least one more named field (owner / basket /
	// tenant), with numeric evidence — two numeric fields,
	// or a long string id beside a numeric scope field.
	// A bare total/status fragment, or {"id":1,"x":2},
	// proves nothing about whose object this is.
	lower := strings.ToLower(token)
	if !strings.Contains(lower, `"id":`) {
		return false
	}
	// At least two distinct identity-shaped scalar
	// fields (wave 9): a token scoped only by a mutable
	// field ({"id":12,"quantity":3}) has no semantic
	// identity to rescue it, so a quantity change read
	// as a deletion. Refuse it instead of judging.
	identityKeys := map[string]bool{}
	for _, m := range tokenFieldRe.FindAllStringSubmatch(token, -1) {
		if isGraphQLIDKey(m[1]) {
			identityKeys[m[1]] = true
		}
	}
	if len(identityKeys) < 2 {
		return false
	}
	numericFields := 0
	for i := 0; i+1 < len(token); i++ {
		if token[i] == ':' && token[i+1] >= '0' && token[i+1] <= '9' {
			numericFields++
		}
	}
	// Quoted keys other than "id", at least one of them a
	// real field name (3+ chars).
	namedScope := false
	for rest := token; ; {
		i := strings.Index(rest, `"`)
		if i < 0 {
			break
		}
		j := strings.Index(rest[i+1:], `"`)
		if j < 0 {
			break
		}
		key := rest[i+1 : i+1+j]
		if !strings.EqualFold(key, "id") && len(key) >= 3 &&
			i+1+j+1 < len(rest) && rest[i+1+j+1] == ':' {
			namedScope = true
		}
		rest = rest[i+1+j+1:]
	}
	if !namedScope {
		return false
	}
	if numericFields >= 2 {
		return true
	}
	// Long string id ("id":"<8+ chars>") + one numeric
	// scope field is the UUID-id shape.
	if numericFields >= 1 {
		if i := strings.Index(lower, `"id":"`); i >= 0 {
			// Measure in lower, not token: ToLower does
			// not preserve byte length (U+023A expands
			// 2->3 bytes), so an offset found in lower
			// can slice token out of range (wave8C).
			rest := lower[i+len(`"id":"`):]
			if j := strings.Index(rest, `"`); j >= 8 {
				return true
			}
		}
	}
	return false
}

func JudgeMarkerlessDelete(in MarkerlessDeleteInput) Decision {
	d := Decision{
		OwnerLabel: in.OwnerLabel, AccessedAs: in.AccessedAs,
		Class: ClassObjectDelete,
	}
	inconclusive := func(reason string) Decision {
		d.Verdict, d.Rule, d.Class = Inconclusive, RuleStateAmbiguous, ""
		d.Reason = reason
		return d
	}
	if !strongObjectToken(in.ObjectToken) || !strongObjectToken(in.ControlToken) {
		return inconclusive("object/control token too weak to prove identity (need composite fragment with at least two identity fields, e.g. id plus a scope id); refusing to judge")
	}
	if in.ObjectToken == in.ControlToken ||
		strings.Contains(in.ObjectToken, in.ControlToken) ||
		strings.Contains(in.ControlToken, in.ObjectToken) {
		return inconclusive("object and control tokens overlap; the control proves nothing")
	}
	if !distinctIdentities(in.OwnerLabel, in.AccessedAs) {
		return inconclusive("owner and accessed-as must be distinct named identities; a self-delete is not a finding")
	}
	if labelHasControls(in.OwnerLabel) || labelHasControls(in.AccessedAs) {
		d.OwnerLabel = sanitizeFieldText(in.OwnerLabel)
		d.AccessedAs = sanitizeFieldText(in.AccessedAs)
		return inconclusive("identity labels carry control characters; the record cannot be judged or safely reported")
	}
	for _, volatile := range []string{"updatedat", "updated_at", "timestamp", "etag", "version", "modified"} {
		if strings.Contains(strings.ToLower(in.ObjectToken), volatile) ||
			strings.Contains(strings.ToLower(in.ControlToken), volatile) {
			return inconclusive("token names a volatile field; its disappearance proves nothing")
		}
	}
	if in.PreStatus < 200 || in.PreStatus >= 300 || in.PreStatus == 206 ||
		!json.Valid([]byte(strings.TrimSpace(in.PreBody))) ||
		softErrorEnvelope(in.PreBody) || systematicWriteRefusalBody(in.PreBody) ||
		tokenCount(in.PreBody, in.ObjectToken) != 1 ||
		tokenCount(in.PreBody, in.ControlToken) != 1 {
		d.Verdict, d.Rule, d.Class = Inconclusive, RuleNoPreState, ""
		d.Reason = "owner pre-state does not contain both the object and control tokens; plant fresh owned objects, no judgement"
		return d
	}
	if jsonAmbiguousBody(in.PreBody) || jsonAmbiguousBody(in.PostBody) {
		// Duplicate keys / trailing data: which object
		// state the owner view shows (soft-deleted under
		// one spelling, live under the other; public
		// under one, private under the other) depends on
		// the reader, so token movement proves nothing
		// (lane V second pass, 2026-12-29).
		return inconclusive("owner pre/post-state body is parser-ambiguous JSON (duplicate keys or trailing data); token movement cannot be attributed")
	}
	if semanticTokenSoftDeleted(in.PreBody, in.ObjectToken) ||
		semanticTokenSoftDeleted(in.PreBody, in.ControlToken) {
		// Already soft-deleted before B's delete: the row
		// vanishing (or staying) afterwards proves
		// nothing about B (mirrors JudgeWrite).
		d.Verdict, d.Rule, d.Class = Inconclusive, RuleNoPreState, ""
		d.Reason = "owner pre-state object/control is already soft-deleted; plant fresh owned objects, no judgement"
		return d
	}
	// Shared-by-design: the owner view declares the
	// object public or shared with B, so B's delete is
	// legitimate access however the tokens move — and
	// an intact object beside it is not enforcement
	// proof either (lane A; see shared.go).
	if pub, shared := SharingWriteGrants(in.PreBody, in.AccessedAs); pub || shared {
		rule := RuleSharedBaseline
		what := "shared with " + strings.TrimSpace(in.AccessedAs)
		if pub {
			rule, what = RulePublicAccess, "public"
		}
		d.Verdict, d.Rule, d.Class = Inconclusive, rule, ""
		d.Reason = "owner pre-state declares the object " + what + "; a cross-identity delete of a shared/public object proves no BOLA"
		return d
	}
	// A 206 partial owner view can omit the object
	// token by range alone while keeping the control,
	// and a soft-error/systematic envelope around the
	// surviving control is a session shell, not a
	// delete proof (review 2026-12-26; JudgeWrite
	// already rejects both shapes).
	if in.PostStatus < 200 || in.PostStatus >= 300 || in.PostStatus == 206 ||
		!json.Valid([]byte(strings.TrimSpace(in.PostBody))) ||
		softErrorEnvelope(in.PostBody) || systematicWriteRefusalBody(in.PostBody) {
		return inconclusive(fmt.Sprintf("owner post-state status %d, partial (206), non-JSON or soft-error/systematic shell; list/session failure cannot be excluded", in.PostStatus))
	}
	if tokenCount(in.PostBody, in.ObjectToken) > 1 {
		return inconclusive("object token duplicated in owner post-state; the owner view itself changed, delete is unattributed")
	}
	if tokenCount(in.PostBody, in.ControlToken) != 1 ||
		semanticTokenSoftDeleted(in.PostBody, in.ControlToken) {
		return inconclusive("control object missing or soft-deleted in owner post-state; the owner view itself changed, delete is unattributed")
	}
	// A surviving row marked soft-deleted is a delete,
	// exactly as in JudgeWrite — not an intact object.
	objectSoftDeleted := semanticTokenSoftDeleted(in.PostBody, in.ObjectToken)
	objectGone := !tokenPresent(in.PostBody, in.ObjectToken) || objectSoftDeleted
	writeClean := in.WriteStatus >= 200 && in.WriteStatus < 300 &&
		in.WriteStatus != 206 &&
		!writeRefusalShape(in.WriteBody) &&
		(strings.TrimSpace(in.WriteBody) == "" ||
			strings.HasPrefix(strings.TrimSpace(in.WriteBody), "{") ||
			strings.HasPrefix(strings.TrimSpace(in.WriteBody), "["))
	if objectGone && !writeClean {
		return inconclusive(fmt.Sprintf("object gone but write was not cleanly accepted (status %d); change is unattributed", in.WriteStatus))
	}
	if objectGone {
		d.Verdict, d.Rule = Confirmed, RuleStateDeleted
		how := "object token absent from owner post-state"
		if objectSoftDeleted {
			how = "object row soft-deleted in owner post-state"
		}
		d.Reason = fmt.Sprintf("%s's DELETE removed %s's owned object: %s, control token intact, write accepted (%d)",
			in.AccessedAs, in.OwnerLabel, how, in.WriteStatus)
		return d
	}
	if in.WriteStatus == 0 {
		return inconclusive("write leg has no status (transport failure); authorization never judged")
	}
	// Systematic refusals (status, soft-200 body, login
	// bounce) never judged authorization: an intact
	// object beside one is not proof of enforcement.
	if systematicRefusalStatus(in.WriteStatus) || in.WriteStatus == 206 ||
		systematicWriteRefusalBody(in.WriteBody) {
		return inconclusive(fmt.Sprintf("object intact but write answered %d with a systematic refusal shape; endpoint never judged authorization", in.WriteStatus))
	}
	d.Verdict, d.Rule, d.Class = NotConfirmed, RuleStateUnchanged, ""
	d.Reason = "object and control tokens both intact in owner post-state; delete was refused or no-op"
	return d
}

// CombineMarkerless mirrors ConfirmTwice for markerless
// delete decisions: reportable only when BOTH runs
// confirmed the same class; one confirmed + one
// inconclusive is an inconclusive candidate, class
// cleared (2026-12-21 reviewer: ConfirmTwice's
// marker-bound check must not silently govern these).
func CombineMarkerless(first, second Decision) Decision {
	same := func(a, b string) bool {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	if first.Verdict == Confirmed && second.Verdict == Confirmed &&
		first.Class == ClassObjectDelete && second.Class == ClassObjectDelete &&
		distinctIdentities(first.OwnerLabel, first.AccessedAs) &&
		distinctIdentities(second.OwnerLabel, second.AccessedAs) &&
		!labelHasControls(first.OwnerLabel) &&
		!labelHasControls(first.AccessedAs) &&
		!labelHasControls(second.OwnerLabel) &&
		!labelHasControls(second.AccessedAs) &&
		!labelHasControls(first.Field) &&
		same(first.OwnerLabel, second.OwnerLabel) &&
		same(first.AccessedAs, second.AccessedAs) &&
		first.Rule == RuleStateDeleted && second.Rule == RuleStateDeleted &&
		// Markerless means no hash, or a real hex hash:
		// a shared non-hex "hash" binds nothing
		// (ConfirmTwice parity, wave3 lane A).
		((first.MarkerHash == "" && second.MarkerHash == "") ||
			(validProofHashShape(first.MarkerHash) &&
				validProofHashShape(second.MarkerHash) &&
				strings.EqualFold(first.MarkerHash, second.MarkerHash))) &&
		first.Field == second.Field && first.FieldPath == second.FieldPath {
		return Decision{
			Verdict: Confirmed, Class: first.Class,
			Rule: RuleStateDeleted, Reportable: true,
			OwnerLabel: first.OwnerLabel, AccessedAs: first.AccessedAs,
			Reproductions: 2,
			Reason:        "markerless delete confirmed on two clean runs with fresh objects; " + first.Reason,
		}
	}
	if first.Verdict == Confirmed || second.Verdict == Confirmed {
		return Decision{
			Verdict: Inconclusive,
			Reason:  "markerless delete confirmed once but not reproduced cleanly; candidate only, not reportable",
		}
	}
	if first.Verdict == NotConfirmed && second.Verdict == NotConfirmed {
		return Decision{Verdict: NotConfirmed, Rule: RuleStateUnchanged, OwnerLabel: first.OwnerLabel, AccessedAs: first.AccessedAs, Reason: first.Reason}
	}
	return Decision{Verdict: Inconclusive, Rule: RuleStateAmbiguous, OwnerLabel: first.OwnerLabel, AccessedAs: first.AccessedAs, Reason: first.Reason}
}

// TokenPresent is the exported token matcher for
// cleanup verification (same boundary rules as judging).
func TokenPresent(body, token string) bool { return tokenPresent(body, token) }

// TokenSoftDeleted is the exported soft-delete check for
// cleanup verification: a row surviving with deleted_at
// set is deleted, however present its token still is.
func TokenSoftDeleted(body, token string) bool {
	return semanticTokenSoftDeleted(body, token)
}

// tokenCount counts boundary-respecting occurrences,
// whitespace-insensitively: duplicated pretty-printed
// fragments count twice, so an ambiguous pre-state with
// two copies of the object token cannot judge.
func tokenCount(body, token string) int {
	textual := len(tokenOccurrences(body, token))
	if semantic := semanticTokenCount(body, token); semantic > textual {
		return semantic
	}
	return textual
}
