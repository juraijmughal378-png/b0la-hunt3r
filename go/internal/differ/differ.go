// Package differ is the response differ: dynamic-content
// normalisation plus a structural diff over two response bodies.
//
// It exists because every comparison this project makes — the
// Week 4 oracle comparing a cross-identity response against the
// owner's, the Week 5 false-positive work, the existence-oracle
// check from the 2026-12-06 extra research — dies the same death
// without it: two fetches of the SAME object differ in timestamps,
// rotated CSRF tokens, nonces and counters, and a naive byte diff
// reports a difference where nothing meaningful changed. That is
// Autorize's documented false-positive hole. The normaliser masks
// exactly the value classes that legitimately rotate between
// fetches, and nothing else; the diff then reports what is left.
//
// The discipline is the project's usual one, in both directions:
//
//   - Masking is by NAME for bookkeeping/session fields (the same
//     volatile-key rule ownership's core projection uses, plus
//     sessionvalues' session-field names) and by SHAPE for string
//     values (ISO-8601 timestamps, JWTs, epoch strings, long hex
//     tokens) — but shape masking never applies under an
//     ID-shaped key: object identifiers are the signal this tool
//     exists to compare, and two different IDs must stay
//     different after normalisation. UUIDs are NOT shape-masked
//     in JSON at all: a UUID is the canonical unguessable object
//     ID (see idanalysis), so in structured bodies it is treated
//     as an identifier wherever it appears; a per-request UUID
//     an API embeds (request_id and friends) shows up as one
//     named difference, which is honest noise next to the risk
//     of masking a foreign object's ID into equality. In free
//     text, where UUIDs are overwhelmingly trace IDs in log and
//     error lines, they are masked.
//   - Equality is exact after masking. There is deliberately no
//     subset or similarity mode: a response that merely carries
//     LESS (a server stripping a private field for a non-owner)
//     must not compare equal to the full one — that confusion is
//     what reclassified a genuine leak as public during the
//     shared-marking work, and the differ does not repeat it.
//
// Pure and offline: inputs are response-body strings, outputs are
// values; no network I/O, inputs never mutated. The replay engine
// (Week 3) and the oracle (Week 4) are the intended consumers;
// this package is groundwork, not a finding path — a difference
// is evidence to weigh, never a verdict.
package differ

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sessionvalues"
)

// Placeholders substituted for masked values. The class is kept
// in the placeholder so a diff can still show WHAT rotated.
const (
	MaskVolatile = "<volatile>"
	MaskSession  = "<session>"
	MaskTime     = "<timestamp>"
	MaskUUID     = "<uuid>"
	MaskJWT      = "<jwt>"
	MaskEpoch    = "<epoch>"
	MaskHex      = "<hex>"
)

// Difference is one structural difference between two normalised
// bodies. Path is dot-joined object keys with [i] for array
// indices ("items[2].owner_id"); "$" names the root. Kind is
// "changed", "added" (present only in B) or "removed" (present
// only in A). A and B carry the NORMALISED renderings of the two
// sides (truncated), so a masked secret can never land in a diff.
type Difference struct {
	Path string
	Kind string
	A    string
	B    string
}

// Result is the outcome of Diff: Equal when the two bodies are
// identical after normalisation, Differences otherwise.
type Result struct {
	Equal       bool
	Differences []Difference
}

var (
	isoTimeRe = regexp.MustCompile(
		`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$`)
	longHexRe  = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)
	epochRe    = regexp.MustCompile(`^\d{10}$|^\d{13}$`)
	camelSplit = regexp.MustCompile(`([a-z0-9])([A-Z])`)

	// Text-level shapes, for non-JSON bodies: the same classes,
	// found inside prose/HTML instead of as whole scalars. Epoch
	// strings are not masked in text — a bare 10-digit run in
	// prose is too ambiguous to call a timestamp.
	textUUIDRe = regexp.MustCompile(
		`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	textISOTimeRe = regexp.MustCompile(
		`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?`)
	textJWTRe = regexp.MustCompile(
		`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	textHexRe = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
)

// snakeKey normalises a field name the way ownership does:
// camelCase split, lowercased (CreatedAt -> created_at).
func snakeKey(key string) string {
	return strings.ToLower(camelSplit.ReplaceAllString(key, "${1}_${2}"))
}

// isVolatileKey mirrors ownership's rule: timestamps and counters
// whose values legitimately change between fetches of one object.
func isVolatileKey(key string) bool {
	snake := snakeKey(key)
	return strings.HasSuffix(snake, "_at") ||
		strings.HasSuffix(snake, "_count") ||
		snake == "timestamp" || snake == "count" ||
		snake == "views" || snake == "likes" || snake == "downloads"
}

// isIDKey reports whether a field name marks an object
// identifier: id, *_id, uuid, *_uuid (after snake normalisation).
// Shape masking never applies under these keys.
func isIDKey(key string) bool {
	snake := snakeKey(key)
	return snake == "id" || strings.HasSuffix(snake, "_id") ||
		snake == "uuid" || strings.HasSuffix(snake, "_uuid")
}

// looksLikeJWT reports whether s is a JWT: three base64url
// segments whose header segment decodes to a JSON object with an
// "alg" key. The header check keeps dotted non-tokens
// ("archive.tar.gz") out of the mask.
func looksLikeJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var claims map[string]any
	if err := json.Unmarshal(header, &claims); err != nil {
		return false
	}
	_, ok := claims["alg"]
	return ok
}

// maskString applies value-shape masking to one string scalar.
// idKey suppresses every shape mask (identifiers are signal).
func maskString(s string, idKey bool) string {
	if idKey {
		return s
	}
	switch {
	case looksLikeJWT(s):
		return MaskJWT
	case isoTimeRe.MatchString(s):
		return MaskTime
	case epochRe.MatchString(s) && plausibleEpoch(s):
		return MaskEpoch
	case longHexRe.MatchString(s):
		return MaskHex
	}
	return s
}

// plausibleEpoch keeps the epoch mask honest: the digits must
// name a time between 2001 and 2100 (seconds or milliseconds).
func plausibleEpoch(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return false
	}
	if len(s) == 13 {
		n /= 1000
	}
	return n >= 978307200 && n <= 4102444800
}

// NormalizeValue masks one parsed JSON value (as produced by
// jsonx.Parse) and returns the masked tree. Object values under
// volatile or session keys are replaced wholesale, whatever
// their shape; every other string scalar passes shape masking.
func NormalizeValue(value any) any {
	return normalize(value, false)
}

func normalize(value any, idKey bool) any {
	switch v := value.(type) {
	case *jsonx.Object:
		out := &jsonx.Object{Values: make(map[string]any, len(v.Keys))}
		for _, key := range v.Keys {
			out.Keys = append(out.Keys, key)
			child := v.Values[key]
			switch {
			case isVolatileKey(key):
				out.Values[key] = MaskVolatile
			case sessionvalues.IsSessionField(key):
				out.Values[key] = MaskSession
			default:
				out.Values[key] = normalize(child, isIDKey(key))
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalize(item, idKey)
		}
		return out
	case string:
		return maskString(v, idKey)
	default:
		return value
	}
}

// NormalizeBody normalises one response body and renders it
// deterministically: canonical JSON (sorted keys, compact) for
// JSON bodies, text-masked output for anything else. Two bodies
// that differ only in masked content render identically.
func NormalizeBody(body string) string {
	if parsed, err := jsonx.Parse([]byte(body)); err == nil {
		if canonical, err := jsonx.Canonical(NormalizeValue(parsed)); err == nil {
			return string(canonical)
		}
	}
	return normalizeText(body)
}

// normalizeText masks the recognisable shapes inside a non-JSON
// body. JWT first (its segments are hex/base64-shaped), then
// UUIDs, timestamps, long hex.
var canaryTextRe = regexp.MustCompile(`b0la-canary-[0-9a-fA-F]{32}`)

func normalizeText(body string) string {
	// Protect canary markers first: their hex tail would
	// otherwise be masked as generic hex, erasing the
	// exact difference the oracle cares about. The
	// marker itself is kept verbatim (it is signal, and
	// differ output is internal comparison, not a report).
	markers := canaryTextRe.FindAllString(body, -1)
	protected := body
	for i, m := range markers {
		protected = strings.Replace(protected, m, fmt.Sprintf("\x00canary%d\x00", i), 1)
	}
	out := textJWTRe.ReplaceAllString(protected, MaskJWT)
	out = textUUIDRe.ReplaceAllString(out, MaskUUID)
	out = textISOTimeRe.ReplaceAllString(out, MaskTime)
	out = textHexRe.ReplaceAllString(out, MaskHex)
	for i, m := range markers {
		out = strings.Replace(out, fmt.Sprintf("\x00canary%d\x00", i), m, 1)
	}
	return out
}

// Diff compares two response bodies after normalisation.
func Diff(a, b string) Result {
	na, nb := NormalizeBody(a), NormalizeBody(b)
	if na == nb {
		return Result{Equal: true}
	}
	pa, errA := jsonx.Parse([]byte(a))
	pb, errB := jsonx.Parse([]byte(b))
	if errA != nil || errB != nil {
		// At least one side is not JSON: the normalised texts
		// differ, and there is no structure to point into.
		return Result{Differences: []Difference{{
			Path: "$", Kind: "changed",
			A: truncate(na), B: truncate(nb),
		}}}
	}
	var diffs []Difference
	diffValue("$", NormalizeValue(pa), NormalizeValue(pb), &diffs)
	if len(diffs) == 0 {
		// Normalised trees are structurally equal but rendered
		// differently — should not happen (canonical rendering is
		// deterministic); report a root change rather than lie.
		diffs = append(diffs, Difference{
			Path: "$", Kind: "changed",
			A: truncate(na), B: truncate(nb),
		})
	}
	return Result{Differences: diffs}
}

func diffValue(path string, a, b any, out *[]Difference) {
	switch av := a.(type) {
	case *jsonx.Object:
		bv, ok := b.(*jsonx.Object)
		if !ok {
			addChanged(path, a, b, out)
			return
		}
		seen := make(map[string]bool, len(av.Keys))
		for _, key := range av.Keys {
			seen[key] = true
			childPath := joinPath(path, key)
			if _, present := bv.Values[key]; !present {
				*out = append(*out, Difference{
					Path: childPath, Kind: "removed",
					A: truncate(render(av.Values[key])),
				})
				continue
			}
			diffValue(childPath, av.Values[key], bv.Values[key], out)
		}
		for _, key := range bv.Keys {
			if !seen[key] {
				*out = append(*out, Difference{
					Path: joinPath(path, key), Kind: "added",
					B: truncate(render(bv.Values[key])),
				})
			}
		}
	case []any:
		bv, ok := b.([]any)
		if !ok {
			addChanged(path, a, b, out)
			return
		}
		for i := 0; i < len(av) && i < len(bv); i++ {
			diffValue(indexPath(path, i), av[i], bv[i], out)
		}
		for i := len(bv); i < len(av); i++ {
			*out = append(*out, Difference{
				Path: indexPath(path, i), Kind: "removed",
				A: truncate(render(av[i])),
			})
		}
		for i := len(av); i < len(bv); i++ {
			*out = append(*out, Difference{
				Path: indexPath(path, i), Kind: "added",
				B: truncate(render(bv[i])),
			})
		}
	default:
		if render(a) != render(b) {
			addChanged(path, a, b, out)
		}
	}
}

func addChanged(path string, a, b any, out *[]Difference) {
	*out = append(*out, Difference{
		Path: path, Kind: "changed",
		A: truncate(render(a)), B: truncate(render(b)),
	})
}

func joinPath(path, key string) string {
	if path == "$" {
		return key
	}
	return path + "." + key
}

func indexPath(path string, i int) string {
	return path + "[" + strconv.Itoa(i) + "]"
}

// render renders one normalised value compactly (canonical JSON).
func render(value any) string {
	canonical, err := jsonx.Canonical(value)
	if err != nil {
		return ""
	}
	return string(canonical)
}

const maxExcerpt = 80

func truncate(s string) string {
	if len(s) <= maxExcerpt {
		return s
	}
	return s[:maxExcerpt] + "…"
}
