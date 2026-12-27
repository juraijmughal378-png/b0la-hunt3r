// Package mutation generates deterministic ID-swap
// mutations of a recorded request for cross-identity
// replay (Week 3/5): the owner's object ID is replaced
// with another identity's object ID, one location at a
// time, so the replay/oracle pipeline can judge each
// reference independently.
//
// A mutation is emitted only where the owner ID actually
// occurs, and never when it would be identical to the
// original request. Matching is boundary-aware: an ID
// flanked by ASCII letters or digits is part of a larger
// token and does not count (owner "12" does not match
// inside "123"), while an ID embedded behind a separator
// does ("user-42", "42.json"). Scheme, authority, query
// keys, JSON keys and the URL fragment are never touched:
// they do not name the object.
//
// Relay GraphQL global IDs (base64 Type:local, see
// internal/globalid) in JSON string fields are swapped
// semantically, not textually: when the owner ID is the
// local ID inside an encoded value, or the encoded value
// itself, the replacement is re-encoded under the same
// type, alphabet and padding, so variables.id stays a
// global ID naming the other identity's object instead of
// degrading to a bare local ID the resolver would reject
// for the wrong reason. A replacement naming a different
// type is a type-confusion probe: never emitted by
// Mutate, only by MutateWithOptions with
// IncludeTypeConfusion set, and then under its own kind
// so no consumer can auto-confirm it by accident.
//
// This package only builds request variants; it sends no
// traffic. Every variant is gated on a replayable
// recording shape (operatorBase: canonical
// non-TRACE/CONNECT verb, absolute http/https URL with
// no embedded credentials — wave 16C, mirroring round
// 2); scope and rate guardrails stay with the replay
// engine.
package mutation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/globalid"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// MaxMutations caps the variants Mutate returns, so a
// request referencing the ID dozens of times cannot fan
// out into an unbounded replay set. The cap keeps the
// first MaxMutations in deterministic order.
const MaxMutations = 32

// Mutation kinds: the location whose owner ID was swapped.
const (
	KindPath     = "path"
	KindQuery    = "query"
	KindJSONBody = "json_body"
	KindFormBody = "form_body"
	KindHeader   = "header"
	// KindGlobalID: a Relay global ID in a JSON string
	// field, re-encoded under the same type.
	KindGlobalID = "global_id"
	// KindGlobalIDTypeConfusion: opt-in only, flagged
	// separately, never auto-confirm.
	KindGlobalIDTypeConfusion = "global_id_type_confusion"
)

// Options tunes MutateWithOptions. The zero value is
// exactly Mutate.
type Options struct {
	// IncludeTypeConfusion additionally emits global-ID
	// replacements naming a different type than the
	// observed value. Off by default: serving one proves
	// at most cross-type resolution, so it must be an
	// explicit operator choice.
	IncludeTypeConfusion bool
}

// Mutation is one ID-swapped variant of a recorded
// request. Method, URL and Body are the full request to
// replay; exactly one location differs from the original.
// Headers holds header overrides to apply on top of the
// replaying identity's own headers and is populated only
// for KindHeader mutations (nil otherwise). Description
// names the swapped location without embedding either ID.
// SafetyClass/RequiresAllowWrites/OracleJudge carry the
// same gating contract as round 2 PlanEntry (2026-12-25
// lane N): a DELETE recording, a safe verb tunnelling a
// write (_method=DELETE, action=delete) or a destructive
// custom-action URL (/notes/42/delete) is destructive,
// gated and write-judged — never an unlabelled variant a
// consumer could replay as a read. The destructive label
// is also appended to Description so serialised plans
// that copy only the description still carry it.
type Mutation struct {
	Kind                string
	Method              string
	URL                 string
	Body                string
	Headers             map[string]string
	Description         string
	SafetyClass         string
	RequiresAllowWrites bool
	OracleJudge         string
}

// commonIDHeaders are the header names treated as object
// references. Session, request-tracing and OAuth client
// headers are deliberately absent: swapping those tests
// authentication plumbing, not object ownership.
var commonIDHeaders = map[string]bool{
	"x-object-id": true, "x-user-id": true,
	"x-account-id": true, "x-tenant-id": true,
	"x-customer-id": true, "x-owner-id": true,
	"x-resource-id": true, "x-entity-id": true,
	"x-record-id": true, "x-document-id": true,
	"x-file-id": true, "x-order-id": true,
	"x-project-id": true, "x-organization-id": true,
	"x-org-id": true, "x-workspace-id": true,
	"x-team-id": true, "x-group-id": true,
	"x-member-id": true, "x-profile-id": true,
	"x-id":      true,
	"object-id": true, "user-id": true,
	"tenant-id": true, "account-id": true,
	"customer-id": true, "owner-id": true,
	"resource-id": true,
}

// Mutate returns the ID-swap variants of ex, replacing
// ownerID with otherID one occurrence at a time in, in
// order: URL path segments, URL query values, JSON body
// string/number fields, form body values, and common ID
// headers recorded with values. Identical variants are
// deduplicated and the result is capped at MaxMutations.
// It returns nil when either ID is empty, the IDs are
// equal, the owner ID occurs nowhere it can be swapped,
// or the recording is not replayable (operatorBase: a
// TRACE/CONNECT or non-token method, or a URL that is
// not absolute http/https with a concrete host and no
// embedded credentials — wave 16C; before this, a
// header/body swap happily carried a file:// or
// credential-bearing URL, or a TRACE method, into the
// replay plan round 2 would have refused).
func Mutate(ex models.Exchange, ownerID, otherID string) []Mutation {
	return MutateWithOptions(ex, ownerID, otherID, Options{})
}

// MutateWithOptions is Mutate with explicit Options.
func MutateWithOptions(ex models.Exchange, ownerID, otherID string, opts Options) []Mutation {
	if ownerID == "" || otherID == "" || ownerID == otherID {
		return nil
	}
	original, ok := operatorBase(ex)
	if !ok {
		return nil
	}
	var out []Mutation
	seen := map[string]bool{}
	add := func(m Mutation) {
		if len(out) >= MaxMutations {
			return
		}
		if m.URL == ex.URL && m.Body == ex.RequestBody && len(m.Headers) == 0 {
			return // identical to the original request
		}
		key := mutationKey(m)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, m)
	}
	base := Mutation{Method: original, URL: ex.URL, Body: ex.RequestBody}
	// Effective-verb labelling (lane N): the recorded
	// method, any embedded override/action carrier in
	// URL/body, a recorded override header, and a
	// destructive custom-action URL all decide the class.
	probe := PlanEntry{Method: original, URL: ex.URL, Body: ex.RequestBody}
	for _, h := range ex.RequestHeaders {
		if h.Present && overrideCarrierNames[normalizeHeaderName(strings.TrimSpace(h.Name))] {
			if probe.Headers == nil {
				probe.Headers = map[string]string{}
			}
			probe.Headers[strings.TrimSpace(h.Name)] = h.Value
		}
	}
	base.SafetyClass, base.RequiresAllowWrites, base.OracleJudge =
		safetyForEntry(probe)
	labelDestructive := base.SafetyClass == SafetyDestructive
	origAdd := add
	add = func(m Mutation) {
		// Reclassify the finished mutation (review
		// 2026-12-27): the swapped-in value can itself
		// create the destructive carrier
		// (?action=42 -> ?action=delete).
		if cls, req, judge := safetyForEntry(PlanEntry{
			Method: m.Method, URL: m.URL, Body: m.Body,
			Headers: m.Headers,
		}); cls == SafetyDestructive {
			m.SafetyClass, m.RequiresAllowWrites, m.OracleJudge = cls, req, judge
			if !strings.Contains(m.Description, "destructive") {
				m.Description += " (destructive, requires allow-writes, write oracle)"
			}
		}
		if labelDestructive &&
			!strings.Contains(m.Description, "destructive") {
			m.Description += " (destructive, requires allow-writes, write oracle)"
		}
		origAdd(m)
	}

	parts := splitURL(ex.URL)
	for _, hit := range pathHits(parts.path, ownerID) {
		if len(out) >= MaxMutations {
			return out
		}
		m := base
		m.Kind = KindPath
		m.URL = parts.withPath(replaceAt(parts.path, hit.start, hit.end, url.PathEscape(otherID)))
		m.Description = fmt.Sprintf("swap owner ID in path segment %d", hit.segment)
		add(m)
	}
	for _, hit := range pairHits(parts.query, ownerID, false) {
		if len(out) >= MaxMutations {
			return out
		}
		m := base
		m.Kind = KindQuery
		m.URL = parts.withQuery(replaceAt(parts.query, hit.start, hit.end, url.QueryEscape(otherID)))
		m.Description = fmt.Sprintf("swap owner ID in query parameter %q", cleanName(hit.name))
		add(m)
	}
	globalHits, claimed := globalIDHits(
		ex.RequestBody, ownerID, otherID, opts.IncludeTypeConfusion)
	bodyHits := appendNonOverlapping(globalHits,
		dropOverlapping(jsonHits(ex.RequestBody, ownerID, otherID), claimed))
	sort.Slice(bodyHits, func(i, j int) bool { return bodyHits[i].start < bodyHits[j].start })
	for _, hit := range bodyHits {
		if len(out) >= MaxMutations {
			return out
		}
		m := base
		m.Kind = KindJSONBody
		m.Description = "swap owner ID in JSON " + hit.what + " field"
		if hit.kind != "" {
			m.Kind = hit.kind
			m.Description = hit.description
		}
		m.Body = replaceAt(ex.RequestBody, hit.start, hit.end, hit.replacement)
		add(m)
	}
	if formAllowed(ex) {
		for _, hit := range pairHits(ex.RequestBody, ownerID, true) {
			if len(out) >= MaxMutations {
				return out
			}
			m := base
			m.Kind = KindFormBody
			m.Body = replaceAt(ex.RequestBody, hit.start, hit.end, url.QueryEscape(otherID))
			m.Description = fmt.Sprintf("swap owner ID in form field %q", cleanName(hit.name))
			add(m)
		}
	}
	if headerValueSafe(otherID) {
		for _, h := range ex.RequestHeaders {
			name := strings.TrimSpace(h.Name)
			if !h.Present || h.Value == "" || !commonIDHeaders[strings.ToLower(name)] {
				continue
			}
			for _, hit := range findOccurrences(h.Value, []string{ownerID}) {
				if len(out) >= MaxMutations {
					return out
				}
				replaced := replaceAt(h.Value, hit.start, hit.end, otherID)
				if !headerValueSafe(replaced) {
					// The recorded value itself carries a
					// control byte (e.g. a leading newline):
					// checking otherID alone would let it
					// ride into the override and break
					// header framing on replay.
					continue
				}
				m := base
				m.Kind = KindHeader
				m.Headers = map[string]string{
					name: replaced,
				}
				m.Description = fmt.Sprintf("swap owner ID in header %q", cleanName(name))
				add(m)
			}
		}
	}
	return out
}

// SwapIDs replaces every boundary-aware occurrence of from
// with to in the URL's path segments and query values
// (never the scheme, authority, query keys or fragment),
// escaping to for each location. It reports whether
// anything changed; when nothing matches, or from is
// empty or equal to to, it returns the URL unchanged and
// false.
func SwapIDs(rawURL, from, to string) (string, bool) {
	if from == "" || to == "" || from == to {
		return rawURL, false
	}
	parts := splitURL(rawURL)
	changed := false
	// A hit is not automatically a change: an encoded
	// spelling of from can already be byte-identical to
	// the escaped spelling of to (space's query spelling
	// "+" in a path, replaced by a literal "+" ID, is
	// the fuzz-found case). Compare each component so
	// the flag reports an actual ID change, and return
	// the raw URL untouched when there is none (which
	// also keeps splitURL's backslash canonicalisation
	// from masquerading as a swap).
	if hits := pathHits(parts.path, from); len(hits) > 0 {
		if replaced := replaceAll(parts.path, hits, url.PathEscape(to)); replaced != parts.path {
			parts.path = replaced
			changed = true
		}
	}
	if hits := pairHits(parts.query, from, false); len(hits) > 0 {
		if replaced := replaceAll(parts.query, hits, url.QueryEscape(to)); replaced != parts.query {
			parts.query = replaced
			changed = true
		}
	}
	if !changed {
		return rawURL, false
	}
	return parts.String(), true
}

// --- URL splitting -------------------------------------------------

type urlParts struct {
	head     string // scheme + authority, up to the path
	path     string
	query    string // without the '?'
	hasQuery bool
	fragment string // with the '#', or empty
}

func splitURL(raw string) urlParts {
	var p urlParts
	rest := raw
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		p.fragment = rest[i:]
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		p.query = rest[i+1:]
		p.hasQuery = true
		rest = rest[:i]
	}
	pathStart := 0
	if i := strings.Index(rest, "://"); i >= 0 {
		if j := strings.IndexByte(rest[i+3:], '/'); j >= 0 {
			pathStart = i + 3 + j
		} else {
			pathStart = len(rest)
		}
	} else if i := strings.Index(rest, `:\\`); i >= 0 || strings.HasPrefix(rest, `\\`) {
		// Backslash authority: the
		// authority is still not the object; the path
		// separators canonicalise to '/'.
		authStart := i + 3
		if strings.HasPrefix(rest, `\\`) {
			authStart = 2
		}
		rest = strings.ReplaceAll(rest, `\`, "/")
		if j := strings.IndexByte(rest[authStart:], '/'); j >= 0 {
			pathStart = authStart + j
		} else {
			pathStart = len(rest)
		}
	} else if strings.HasPrefix(rest, "//") {
		if j := strings.IndexByte(rest[2:], '/'); j >= 0 {
			pathStart = 2 + j
		} else {
			pathStart = len(rest)
		}
	} else if i := strings.IndexByte(rest, ':'); i > 0 && isScheme(rest[:i]) {
		// Opaque URI (mailto:..., urn:...): no path or
		// query names an object, so nothing swaps.
		p.head = rest
		return p
	}
	p.head = rest[:pathStart]
	p.path = rest[pathStart:]
	return p
}

func isScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
			i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.')
		if !ok {
			return false
		}
	}
	return s != ""
}

// cleanName folds control/bidi characters in a name
// quoted into a mutation Description, so a hostile
// parameter name cannot forge log lines.
func cleanName(name string) string {
	// Review 2026-12-26: a very long parameter name is
	// secret-shaped (a token pasted as a key); naming it
	// in a Description republishes it into plans/logs.
	if len(name) > 32 {
		return "<redacted>"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return '\ufffd'
		}
		return r
	}, name)
}

func (p urlParts) String() string {
	s := p.head + p.path
	if p.hasQuery {
		s += "?" + p.query
	}
	return s + p.fragment
}

func (p urlParts) withPath(path string) string {
	p.path = path
	return p.String()
}

func (p urlParts) withQuery(query string) string {
	p.query = query
	return p.String()
}

// --- occurrence finding --------------------------------------------

type hit struct {
	start, end  int
	segment     int    // path: 1-based segment index
	name        string // query/form: parameter or field name
	what        string // JSON: "string" or "number"
	replacement string // JSON: pre-escaped replacement text
	kind        string // global-ID hits: mutation kind override
	description string // global-ID hits: full description
}

func overlapsAny(h hit, others []hit) bool {
	for _, o := range others {
		if h.start < o.end && o.start < h.end {
			return true
		}
	}
	return false
}

// appendNonOverlapping appends the extra hits that do
// not overlap a base hit. Both lists are in document
// order and internally non-overlapping (globalIDHits /
// jsonHits), so one advancing pointer replaces the old
// overlapsAny-per-hit scan, which was quadratic in hit
// count on a body carrying many ID occurrences (Lane F).
func appendNonOverlapping(base, extra []hit) []hit {
	i := 0
	for _, h := range extra {
		for i < len(base) && base[i].end <= h.start {
			i++
		}
		if i < len(base) && h.start < base[i].end &&
			base[i].start < h.end {
			continue // base hit owns this span
		}
		base = append(base, h)
	}
	return base
}

// dropOverlapping removes hits overlapping a claimed span
// (both lists in document order). A whole-string global ID
// naming the owner claims its span even when no swap
// candidate is emitted for it (confusion not opted in,
// unencodable victim): the plain substring swap must not
// mangle the plaintext local ID inside a gid value into
// gid://svc/Type/<whole victim ID> (2026-12-25).
func dropOverlapping(hits, claimed []hit) []hit {
	if len(claimed) == 0 {
		return hits
	}
	out := hits[:0]
	i := 0
	for _, h := range hits {
		for i < len(claimed) && claimed[i].end <= h.start {
			i++
		}
		if i < len(claimed) && h.start < claimed[i].end &&
			claimed[i].start < h.end {
			continue
		}
		out = append(out, h)
	}
	return out
}

// globalIDHits finds whole-string Relay global IDs in
// JSON string values naming the owner object and builds
// the re-encoded replacement. The owner may be given as
// the local ID ("42" matches an encoded User:42) or as a
// global ID in any alphabet/padding spelling; the other
// ID may be a local ID (re-encoded under the observed
// type) or a global ID (same type and dialect: re-encoded
// in the observed spelling; different type, dialect or
// gid service: type-confusion, opt-in only). The gid://
// dialect is recognised too (2026-12-25): the replacement
// keeps the observed service. Embedded-in-a-larger-string
// values are not touched: a GraphQL global ID is a whole
// value.
// The second result is the claimed spans: every
// whole-string global ID naming the owner, candidate or
// not (see dropOverlapping).
func globalIDHits(body, ownerID, otherID string, includeConfusion bool) ([]hit, []hit) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') || !json.Valid([]byte(trimmed)) {
		return nil, nil
	}
	ownerGlobal, ownerIsGlobal := globalid.Decode(ownerID)
	otherGlobal, otherIsGlobal := globalid.Decode(otherID)
	credSpans := credentialJSONSpans(body)
	var hits, claimed []hit
	for i := 0; i < len(body); {
		if body[i] != '"' {
			i++
			continue
		}
		end := scanJSONString(body, i)
		if end < 0 {
			return hits, claimed
		}
		if !isJSONKey(body, end) {
			// Gate before decoding (Lane F perf): a
			// base64 global ID is a base64-alphabet token
			// and a gid carries its scheme, so a plain
			// (unescaped) string value matching neither
			// shape — prose, most titles — cannot be one
			// and is not JSON-unmarshalled just to find
			// out. An unescaped value is its own decoding;
			// only an escaped spelling needs Unmarshal.
			inner := body[i+1 : end-1]
			value, plausible := inner, true
			if strings.Contains(inner, `\`) {
				if err := json.Unmarshal([]byte(body[i:end]), &value); err != nil {
					plausible = false
				}
			} else if len(inner) < 4 ||
				(!base64Alphabet(inner) &&
					!strings.HasPrefix(inner, "gid://")) {
				plausible = false
			}
			if plausible {
				h, emit, claims := globalIDHit(value, ownerID, otherID,
					ownerGlobal, ownerIsGlobal, otherGlobal, otherIsGlobal,
					includeConfusion)
				if claims {
					claimed = append(claimed, hit{start: i + 1, end: end - 1})
				}
				// A global ID under a credential key is
				// claimed (no plain mangling) but never
				// emitted as a swap (lane N).
				if emit && !inSpans(i+1, end-1, credSpans) {
					h.start, h.end = i+1, end-1
					hits = append(hits, h)
				}
			}
		}
		i = end
	}
	return hits, claimed
}

// base64Alphabet reports whether every byte of s is in
// either base64 alphabet (standard or URL-safe, padding
// included) — a necessary condition for a global ID.
func base64Alphabet(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
			'0' <= c && c <= '9' || c == '+' || c == '/' ||
			c == '-' || c == '_' || c == '=') {
			return false
		}
	}
	return true
}

// globalIDHit reports the candidate hit, whether to emit
// it, and whether the value claims its span (it is a
// whole-string global ID naming the owner, so no plain
// substring swap may touch inside it).
func globalIDHit(value, ownerID, otherID string,
	ownerGlobal globalid.GlobalID, ownerIsGlobal bool,
	otherGlobal globalid.GlobalID, otherIsGlobal bool,
	includeConfusion bool) (hit, bool, bool) {
	g, ok := globalid.Decode(value)
	if !ok {
		return hit{}, false, false
	}
	if ownerIsGlobal {
		if g.Key() != ownerGlobal.Key() {
			return hit{}, false, false
		}
	} else if g.LocalID != ownerID &&
		!(g.Kind == globalid.LocalUUID && strings.EqualFold(g.LocalID, ownerID)) {
		return hit{}, false, false
	}
	if otherIsGlobal {
		if otherGlobal.Key() == g.Key() {
			return hit{}, false, true // same object
		}
		replacement, ok := g.WithTypeLocal(otherGlobal.Type, otherGlobal.LocalID)
		if !ok {
			return hit{}, false, true
		}
		// Same type is not enough: a victim observed in
		// another dialect or under another gid service
		// translated into the observed shape is the
		// cross-dialect ambiguity, gated like a type
		// confusion.
		if otherGlobal.Type == g.Type &&
			otherGlobal.Format == g.Format &&
			otherGlobal.Service == g.Service {
			return hit{
				what: "string", replacement: jsonStringInner(replacement, false),
				kind:        KindGlobalID,
				description: fmt.Sprintf("swap owner ID in JSON global-id field (type %s, re-encoded)", g.Type),
			}, true, true
		}
		if !includeConfusion {
			return hit{}, false, true
		}
		description := fmt.Sprintf(
			"TYPE-CONFUSION probe, never auto-confirm: swap JSON global-id field type %s -> %s (re-encoded)",
			g.Type, otherGlobal.Type)
		if otherGlobal.Type == g.Type {
			description = fmt.Sprintf(
				"TYPE-CONFUSION probe, never auto-confirm: swap JSON global-id field type %s across global-ID dialect/service (re-encoded)",
				g.Type)
		}
		return hit{
			what: "string", replacement: jsonStringInner(replacement, false),
			kind:        KindGlobalIDTypeConfusion,
			description: description,
		}, true, true
	}
	if otherID == g.LocalID {
		return hit{}, false, true
	}
	replacement, ok := g.WithLocal(otherID)
	if !ok {
		return hit{}, false, true
	}
	return hit{
		what: "string", replacement: jsonStringInner(replacement, false),
		kind:        KindGlobalID,
		description: fmt.Sprintf("swap owner ID in JSON global-id field (type %s, re-encoded)", g.Type),
	}, true, true
}

// findOccurrences returns the non-overlapping,
// boundary-aware occurrences of any needle in s, in
// document order. An occurrence flanked by an ASCII
// letter or digit is part of a larger token and skipped.
func findOccurrences(s string, needles []string) []hit {
	var hits []hit
	// Lazy seen map (Lane F perf): most strings searched
	// contain no occurrence, and this runs per string
	// value in a large body.
	var seen map[[2]int]bool
	for _, needle := range needles {
		if needle == "" {
			continue
		}
		for from := 0; from+len(needle) <= len(s); {
			i := strings.Index(s[from:], needle)
			if i < 0 {
				break
			}
			start := from + i
			end := start + len(needle)
			if boundaryOK(s, start, end) && !seen[[2]int{start, end}] {
				if seen == nil {
					seen = map[[2]int]bool{}
				}
				seen[[2]int{start, end}] = true
				hits = append(hits, hit{start: start, end: end})
			}
			from = start + 1
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].start != hits[j].start {
			return hits[i].start < hits[j].start
		}
		return hits[i].end > hits[j].end // longest first
	})
	// Drop overlaps (raw and escaped spellings of the
	// same occurrence), keeping the earliest/longest.
	out := hits[:0]
	lastEnd := -1
	for _, h := range hits {
		if h.start >= lastEnd {
			out = append(out, h)
			lastEnd = h.end
		}
	}
	return out
}

func boundaryOK(s string, start, end int) bool {
	if start > 0 {
		if r, _ := utf8.DecodeLastRuneInString(s[:start]); unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
	}
	if end < len(s) {
		if r, _ := utf8.DecodeRuneInString(s[end:]); unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// escapedNeedles returns the spellings an ID may take in
// a URL path, query or form value: raw, path-escaped and
// query-escaped (either hex case — servers decode both),
// and fully percent-encoded, deduplicated.
func escapedNeedles(id string) []string {
	var out []string
	add := func(v string) {
		for _, have := range out {
			if have == v {
				return
			}
		}
		out = append(out, v)
	}
	add(id)
	for _, esc := range []string{url.PathEscape(id), url.QueryEscape(id)} {
		add(esc)
		add(lowerPercentHex(esc))
	}
	var full strings.Builder
	for i := 0; i < len(id); i++ {
		fmt.Fprintf(&full, "%%%02X", id[i])
	}
	add(full.String())
	add(lowerPercentHex(full.String()))
	return out
}

// lowerPercentHex lower-cases the hex digits of every
// %XX escape in s.
func lowerPercentHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			for _, j := range []int{i + 1, i + 2} {
				if 'A' <= b[j] && b[j] <= 'F' {
					b[j] += 'a' - 'A'
				}
			}
		}
	}
	return string(b)
}

// pathHits finds owner ID occurrences inside path
// segments, with offsets into path.
func pathHits(path, ownerID string) []hit {
	var hits []hit
	segment := 0
	prevSeg := ""
	for offset := 0; offset <= len(path); {
		end := strings.IndexByte(path[offset:], '/')
		var seg string
		var segEnd int
		if end < 0 {
			seg = path[offset:]
			segEnd = len(path)
		} else {
			seg = path[offset : offset+end]
			segEnd = offset + end
		}
		if seg != "" {
			segment++
			// Matrix parameters (";jsessionid=...") are
			// session plumbing, never the object: only
			// the segment proper is judged.
			judged := seg
			if i := strings.IndexByte(judged, ';'); i >= 0 {
				judged = judged[:i]
			}
			// Review 2026-12-26: a value under a
			// credential path segment (/reset-password/42,
			// /session/42, token-42) is credential
			// material, not an object reference; swapping
			// it tests authentication plumbing and can
			// manufacture proof, like credential fields.
			if credentialPathSegment(prevSeg) ||
				credentialPathSegment(judged) {
				prevSeg = judged
				if end < 0 {
					break
				}
				offset = segEnd + 1
				continue
			}
			prevSeg = judged
			for _, h := range findOccurrences(judged, escapedNeedles(ownerID)) {
				h.start += offset
				h.end += offset
				h.segment = segment
				hits = append(hits, h)
			}
		}
		if end < 0 {
			break
		}
		offset = segEnd + 1
	}
	return hits
}

// credentialFieldName reports whether a query/form/JSON
// field name names credential material rather than an
// object reference (2026-12-25 lane N). Swapping the
// owner ID inside a password/token/api-key field tests
// authentication plumbing, can lock accounts, and can
// manufacture proof — the same reason credential headers
// are never swapped. Whole-word matching on separator and
// camel humps: "access_token", "user[password]",
// "apiKey" and "csrf-token" count; "author_id" and
// "monkey_id" do not. A bare "key" is an object key and
// stays swappable; "api_key"/"access_key"/"private_key"
// do not.
// fieldWords splits a field/segment name into lower-cased
// words on non-alphanumeric separators and camel humps.
func fieldWords(name string) []string {
	var words []string
	var cur []rune
	prevLower := false
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9') {
			flush()
			prevLower = false
			continue
		}
		if prevLower && r >= 'A' && r <= 'Z' {
			flush()
		}
		cur = append(cur, r)
		prevLower = r >= 'a' && r <= 'z'
	}
	flush()
	return words
}

func credentialFieldName(name string) bool {
	words := fieldWords(name)
	joined := strings.Join(words, "")
	switch joined {
	case "password", "passwd", "pwd", "passphrase",
		"secret", "clientsecret", "apisecret", "apikey",
		"accesskey", "privatekey", "secretkey",
		"accesstoken", "refreshtoken", "idtoken",
		"authtoken", "sessiontoken", "csrftoken",
		"xsrftoken", "token", "auth", "authorization",
		"cookie", "session", "sessionid", "jsessionid",
		"phpsessid", "otp", "totp", "pin", "cvv", "cvc",
		"ssn", "credential", "credentials", "bearer",
		"jwt", "csrf", "xsrf", "hmac", "signature", "sig",
		// Review 2026-12-26.
		"passcode", "authcode", "verificationcode",
		"securitycode", "recoverycode", "magiclink",
		"cardnumber", "passportnumber", "nationalid",
		"iban":
		return true
	}
	for _, w := range words {
		switch w {
		case "password", "passwords", "passwd", "pwd",
			"passphrase", "secret", "secrets",
			"credential", "credentials", "token", "tokens",
			"auth", "authorization", "cookie", "cookies",
			"session", "sessions", "otp", "totp", "cvv", "cvc",
			"ssn", "csrf", "xsrf", "jwt", "bearer",
			"hmac", "passcode", "iban", "passport":
			return true
		}
	}
	// "<qualifier>_code": a verification/auth/security/
	// recovery/mfa/invite code is a credential; a bare
	// object "code" is not (review 2026-12-26).
	for i, w := range words {
		if w == "code" && i > 0 {
			switch words[i-1] {
			case "verification", "auth", "security",
				"recovery", "mfa", "invite", "one":
				return true
			}
		}
	}
	// "<qualifier>_key": api/access/private/secret/
	// encryption/master/signing key is credential
	// material; a bare or object "key" is not.
	for i, w := range words {
		if (w == "key" || w == "keys") && i > 0 {
			switch words[i-1] {
			case "api", "access", "private", "secret",
				"encryption", "master", "signing":
				return true
			}
		}
	}
	return false
}

// credentialPathSegment reports whether a path segment
// names credential material, so the value under it (or
// embedded in it, token-42) is never swapped. Object
// collections stay swappable: /api-keys/42 names an
// object, /session/42 presents a credential.
func credentialPathSegment(seg string) bool {
	if seg == "" {
		return false
	}
	for i := 0; i < 3; i++ {
		decoded, err := url.PathUnescape(seg)
		if err != nil || decoded == seg {
			break
		}
		seg = decoded
	}
	words := fieldWords(seg)
	switch strings.Join(words, "") {
	case "resetpassword", "forgotpassword", "magiclink":
		return true
	}
	for _, w := range words {
		switch w {
		case "token", "tokens", "password", "passwd",
			"session", "auth", "secret", "otp",
			"passcode", "credential", "credentials",
			"invite", "verification":
			return true
		}
	}
	return false
}

// credentialJSONSpans returns the spans of JSON scalar
// values sitting under a credential-named key at any
// depth ({"nested":{"access_token":"42"}},
// {"passwords":["42"]}, {"credentials":{"value":"42"}}),
// so neither the plain nor the global-ID swap touches
// them. Keys are JSON-decoded, so an escaped spelling
// ("pass\u0077ord") counts too.
func credentialJSONSpans(body string) []hit {
	type frame struct {
		obj          bool
		cred         bool // this container sits under a credential key
		pendingCred  bool // next value in this object is credential
		expectingKey bool
	}
	var spans []hit
	var stack []frame
	valueCred := func() bool {
		if len(stack) == 0 {
			return false
		}
		top := stack[len(stack)-1]
		if top.obj {
			return top.pendingCred
		}
		return top.cred
	}
	afterValue := func() {
		if len(stack) > 0 && stack[len(stack)-1].obj {
			stack[len(stack)-1].expectingKey = true
			stack[len(stack)-1].pendingCred = stack[len(stack)-1].cred
		}
	}
	for i := 0; i < len(body); {
		switch c := body[i]; {
		case c == '{' || c == '[':
			stack = append(stack, frame{
				obj: c == '{', cred: valueCred(),
				pendingCred: valueCred(), expectingKey: c == '{',
			})
			i++
		case c == '}' || c == ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			afterValue()
			i++
		case c == '"':
			end := scanJSONString(body, i)
			if end < 0 {
				return spans
			}
			if len(stack) > 0 && stack[len(stack)-1].obj &&
				stack[len(stack)-1].expectingKey && isJSONKey(body, end) {
				var key string
				if json.Unmarshal([]byte(body[i:end]), &key) != nil {
					key = body[i+1 : end-1]
				}
				top := &stack[len(stack)-1]
				top.pendingCred = top.cred || credentialFieldName(key)
				top.expectingKey = false
			} else {
				if valueCred() {
					spans = append(spans, hit{start: i + 1, end: end - 1})
				}
				afterValue()
			}
			i = end
		case c == '-' || ('0' <= c && c <= '9'):
			end := scanJSONNumber(body, i)
			if end > i {
				if valueCred() {
					spans = append(spans, hit{start: i, end: end})
				}
				afterValue()
				i = end
			} else {
				i++
			}
		default:
			i++
		}
	}
	return spans
}

func inSpans(start, end int, spans []hit) bool {
	for _, s := range spans {
		if start >= s.start && end <= s.end {
			return true
		}
	}
	return false
}

// pairHits finds owner ID occurrences in the values of
// '&'-separated key=value pairs (a URL query or a form
// body), with offsets into pairs. Keys are never matched,
// and neither are credential-named fields (lane N).
// When requireFormShape is set, a pair without '=' or
// with an empty key disqualifies the whole string, so
// plain text is not mistaken for form data. Query strings
// do not require it: a bare flag parameter ("?id=42&debug")
// must not suppress the real parameters beside it.
func pairHits(pairs, ownerID string, requireFormShape bool) []hit {
	if pairs == "" {
		return nil
	}
	var hits []hit
	for offset := 0; offset <= len(pairs); {
		// ';' separates pairs on some stacks too: without
		// it "?a=1;access_token=42" judged the credential
		// value as part of a's value and swapped it.
		end := strings.IndexAny(pairs[offset:], "&;")
		var pair string
		var pairEnd int
		if end < 0 {
			pair = pairs[offset:]
			pairEnd = len(pairs)
		} else {
			pair = pairs[offset : offset+end]
			pairEnd = offset + end
		}
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			if requireFormShape {
				return nil
			}
		} else {
			name := pair[:eq]
			// Decode repeatedly for the credential
			// judgement: a double-encoded name
			// (%2570assword) is still read as the
			// credential field by a decoding stack.
			for i := 0; i < 3; i++ {
				decoded, err := url.QueryUnescape(name)
				if err != nil || decoded == name {
					break
				}
				name = decoded
			}
			if credentialFieldName(name) {
				if end < 0 {
					break
				}
				offset = pairEnd + 1
				continue
			}
			for _, h := range findOccurrences(pair[eq+1:], escapedNeedles(ownerID)) {
				h.start += offset + eq + 1
				h.end += offset + eq + 1
				h.name = name
				hits = append(hits, h)
			}
		}
		if end < 0 {
			break
		}
		offset = pairEnd + 1
	}
	return hits
}

// --- JSON body -----------------------------------------------------

// jsonHits finds owner ID occurrences in JSON string
// values and number fields, preserving the body's exact
// formatting. Keys are never matched. A number field is
// swapped only when otherID is itself a valid JSON
// number, so the mutated body stays valid JSON of the
// same shape.
func jsonHits(body, ownerID, otherID string) []hit {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') || !json.Valid([]byte(trimmed)) {
		return nil
	}
	// Needles/replacement hoisted out of the per-string
	// loop (Lane F perf): they depend only on the IDs,
	// and rebuilding them (two JSON marshals, a unicode
	// escape pass, a ReplaceAll) for every string value
	// in a large body dominated this scan's allocations.
	needles := []string{ownerID}
	for _, needle := range []string{
		jsonStringInner(ownerID, false), jsonStringInner(ownerID, true),
		jsonUnicodeEscaped(ownerID), strings.ReplaceAll(ownerID, "/", `\/`)} {
		dup := false
		for _, have := range needles {
			if have == needle {
				dup = true
				break
			}
		}
		if !dup {
			needles = append(needles, needle)
		}
	}
	replacement := jsonStringInner(otherID, false)
	credSpans := credentialJSONSpans(body)
	var hits []hit
	for i := 0; i < len(body); {
		switch c := body[i]; {
		case c == '"':
			end := scanJSONString(body, i)
			if end < 0 {
				return hits
			}
			if !isJSONKey(body, end) {
				inner := body[i+1 : end-1]
				for _, h := range findOccurrences(inner, needles) {
					h.start += i + 1
					h.end += i + 1
					if inSpans(h.start, h.end, credSpans) {
						continue // credential field: never swap
					}
					h.what = "string"
					h.replacement = replacement
					hits = append(hits, h)
				}
			}
			i = end
		case c == '-' || ('0' <= c && c <= '9'):
			end := scanJSONNumber(body, i)
			if end > i && numericEqual(body[i:end], ownerID) && validJSONNumber(otherID) &&
				!inSpans(i, end, credSpans) {
				hits = append(hits, hit{
					start: i, end: end, what: "number",
					replacement: otherID,
				})
			}
			if end > i {
				i = end
			} else {
				i++
			}
		default:
			i++
		}
	}
	return hits
}

// scanJSONString returns the index just past the closing
// quote of the JSON string starting at start, or -1.
func scanJSONString(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

// isJSONKey reports whether the string ending at end is
// an object key: the next non-space byte is ':'.
func isJSONKey(s string, end int) bool {
	for i := end; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r':
			continue
		case ':':
			return true
		default:
			return false
		}
	}
	return false
}

// scanJSONNumber returns the index just past the JSON
// number starting at start, or start if there is none.
func scanJSONNumber(s string, start int) int {
	i := start
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) || !('0' <= s[i] && s[i] <= '9') {
		return start
	}
	if s[i] == '0' {
		i++
	} else {
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
		}
	}
	if i < len(s) && s[i] == '.' {
		j := i + 1
		for j < len(s) && '0' <= s[j] && s[j] <= '9' {
			j++
		}
		if j > i+1 {
			i = j
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		k := j
		for k < len(s) && '0' <= s[k] && s[k] <= '9' {
			k++
		}
		if k > j {
			i = k
		}
	}
	return i
}

func validJSONNumber(s string) bool {
	return s != "" && scanJSONNumber(s, 0) == len(s)
}

// numericEqual compares two numeric spellings by value,
// so owner "42" matches the JSON number 42.0 as well as
// 42, but never 420.
func numericEqual(a, b string) bool {
	if !looseNumeric(b) {
		return false
	}
	// Fast paths (perf sweep 2026-12-23): this runs for
	// every number token in a recorded body, and the
	// big.Rat parse below allocated two Rats per token
	// even when both spellings were plain integers — the
	// overwhelmingly common case, and one whose equality
	// is exact integer equality. Identical spellings of a
	// loose-numeric b are equal by the same argument the
	// hostile-exponent bound below already relies on.
	if a == b {
		return true
	}
	if na, okA := plainIntSpelling(a); okA {
		if nb, okB := plainIntSpelling(b); okB {
			return na == nb
		}
	}
	// A hostile exponent (1e1000000) must not turn the
	// comparison into a big-number blow-up; beyond a
	// generous bound only identical spellings are equal.
	if len(a) > 10000 || len(b) > 10000 || exponentMagnitude(a) > 9999 || exponentMagnitude(b) > 9999 {
		return a == b
	}
	ra, okA := new(big.Rat).SetString(a)
	rb, okB := new(big.Rat).SetString(b)
	return okA && okB && ra.Cmp(rb) == 0
}

// plainIntSpelling returns the canonical spelling of a
// plain integer (optional '-', digits only): leading
// zeros dropped, "-0" folded to "0". ok is false for any
// other shape, which numericEqual leaves to big.Rat.
func plainIntSpelling(s string) (string, bool) {
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0", true
	}
	if neg {
		return "-" + s, true
	}
	return s, true
}

// exponentMagnitude returns |exponent| of a numeric
// spelling, capped above the guard bound.
func exponentMagnitude(s string) int {
	i := strings.IndexAny(s, "eE")
	if i < 0 {
		return 0
	}
	n := 0
	for _, c := range s[i+1:] {
		if '0' <= c && c <= '9' {
			n = n*10 + int(c-'0')
			if n > 9999 {
				return n
			}
		}
	}
	return n
}

// looseNumeric reports whether s is a plain numeric
// spelling (leading zeros allowed, as an ID recorded in
// a path may carry them), rejecting fraction or
// underscore forms big.Rat would otherwise accept.
func looseNumeric(s string) bool {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	digits := 0
	for i < len(s) && '0' <= s[i] && s[i] <= '9' {
		i++
		digits++
	}
	if digits == 0 {
		return false
	}
	if i < len(s) && s[i] == '.' {
		i++
		frac := 0
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
			frac++
		}
		if frac == 0 {
			return false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		exp := 0
		for i < len(s) && '0' <= s[i] && s[i] <= '9' {
			i++
			exp++
		}
		if exp == 0 {
			return false
		}
	}
	return i == len(s)
}

// jsonStringInner returns id escaped as the inside of a
// JSON string literal (without the quotes).
func jsonStringInner(id string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(id); err != nil {
		return id
	}
	quoted := strings.TrimRight(buf.String(), "\n")
	if len(quoted) >= 2 {
		return quoted[1 : len(quoted)-1]
	}
	return id
}

// jsonUnicodeEscaped spells id with every non-ASCII or
// control rune as a JSON \uXXXX escape, the spelling a
// JSON encoder with ASCII output produces.
func jsonUnicodeEscaped(id string) string {
	var b strings.Builder
	for _, r := range id {
		if r < 0x20 || r > 0x7e {
			if r > 0xffff {
				r -= 0x10000
				fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// --- form body / headers -------------------------------------------

// formAllowed reports whether the request body may be
// read as form data: an explicit form content type, or
// no recorded content type and a body that is not JSON.
// A recorded non-form content type is respected, under
// every spelling recordedContentType recognises (Lane F:
// an underscore-spelled Content_Type: text/plain was
// previously read as "missing" here, so a plain-text
// body was form-swapped over a baseline that was never
// form data — the wave 15B hole, in round 1). A
// present-but-ambiguous/unreadable recorded type fails
// closed for the same reason.
func formAllowed(ex models.Exchange) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(ex.RequestBody, "\ufeff"))
	if trimmed == "" || trimmed[0] == '{' || trimmed[0] == '[' {
		return false
	}
	if ct, present, ok := recordedContentType(ex); present {
		if !ok {
			return false
		}
		essence, _, _ := strings.Cut(ct, ";")
		return strings.EqualFold(strings.TrimSpace(essence), "application/x-www-form-urlencoded")
	}
	return true
}

// headerValueSafe rejects IDs that would break header
// framing if placed in a header value.
func headerValueSafe(id string) bool {
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] == 0x7f {
			return false
		}
	}
	return true
}

// --- small helpers -------------------------------------------------

func replaceAt(s string, start, end int, replacement string) string {
	return s[:start] + replacement + s[end:]
}

// replaceAll applies every hit's replacement; hits must
// be in document order and non-overlapping.
func replaceAll(s string, hits []hit, replacement string) string {
	var b strings.Builder
	last := 0
	for _, h := range hits {
		b.WriteString(s[last:h.start])
		b.WriteString(replacement)
		last = h.end
	}
	b.WriteString(s[last:])
	return b.String()
}

// writeKeyField appends one length-prefixed field to a
// deduplication key hash. Length prefixes, not separator
// bytes (Lane F): a body can itself contain the old
// \x00 separator, so two distinct entries whose fields
// merely shifted a boundary across it collided and the
// second was silently deduplicated away. The key is a
// SHA-256 of the length-prefixed fields rather than the
// serialisation itself, so deduplicating entries that
// carry a large recorded body does not copy (and retain
// in the seen map) the whole body per entry.
func writeKeyField(w io.Writer, s string) {
	fmt.Fprintf(w, "%d:", len(s))
	// Chunked copy through a stack buffer: w.Write([]byte(s))
	// would allocate a full copy of a large body per key.
	var buf [4096]byte
	for len(s) > 0 {
		n := copy(buf[:], s)
		_, _ = w.Write(buf[:n])
		s = s[n:]
	}
}

func mutationKey(m Mutation) string {
	keys := make([]string, 0, len(m.Headers))
	for k := range m.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	writeKeyField(h, m.Kind)
	writeKeyField(h, m.Method)
	writeKeyField(h, m.URL)
	writeKeyField(h, m.Body)
	fmt.Fprintf(h, "%d;", len(keys))
	for _, k := range keys {
		writeKeyField(h, k)
		writeKeyField(h, m.Headers[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}
