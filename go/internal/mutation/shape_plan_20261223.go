package mutation

// Shape-level mutation round 2 planning (2026-12-23,
// Week 5 gap 9 in docs/week5-fp-audit.md, pulled
// forward): verb-swap and content-type-swap plans from
// a recorded request *shape* — method, path,
// content type and body kind — rather than a full
// recorded exchange.
//
// The exchange-level planners (round2_20261222.go)
// re-encode concrete bodies. This layer answers the
// earlier, abstract question an operator or scheduler
// asks before any body is in hand: given only the
// shape, which single-variable mutations are sensible,
// in what order, under what safety gate, and what proof
// would confirm each one? It is pure and deterministic:
// no network traffic, no body bytes, no header values.
//
// Design rules, all fail-closed:
//
//   - Single variable only. An entry changes the verb
//     or the content type, never both, so a confirmed
//     result is attributable to exactly one change.
//   - Three safety tiers, finer than the exchange
//     layer's safe/destructive split: read-only
//     (GET/QUERY), state-changing (POST/PUT/PATCH) and
//     destructive (DELETE). DELETE entries always carry
//     RequiresCleanup and OperatorGate and are never
//     AutoSafe; state-changing entries are operator-
//     gated too. Only read-only entries may be AutoSafe,
//     and even they still need the oracle below —
//     AutoSafe means "no cleanup or write gate", never
//     "confirmed by status code".
//   - Every entry binds its expected oracle up front:
//     read-only entries confirm only on the owner's
//     canary/private value reaching the other identity;
//     state-changing and destructive entries confirm
//     only on an owner-side verified state change
//     (absence, for DELETE). A bare 2xx confirms nothing.
//   - Refusals are data, not silence: a non-allowlisted
//     shape, an unplannable verb/path/body-kind, a
//     content-type/body-kind mismatch, a requested auth
//     (or framing) header mutation, and plan-size
//     truncation each produce a named refusal. Auth
//     headers are never mutated: the only header a plan
//     entry may name is Content-Type, on content-type
//     entries.
//   - The plan is ordered safest-first (read-only,
//     state-changing, destructive; verb swaps before
//     content-type swaps within a tier), deduplicated,
//     and capped. Truncation therefore drops the most
//     dangerous entries first, never the safest.

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// BodyKind classifies a recorded request body without
// carrying its bytes.
type BodyKind string

const (
	BodyNone      BodyKind = "none"
	BodyJSON      BodyKind = "json"
	BodyForm      BodyKind = "form"
	BodyXML       BodyKind = "xml"
	BodyText      BodyKind = "text"
	BodyMultipart BodyKind = "multipart"
)

// ShapeSafety is the three-tier safety classification
// of a shape-plan entry.
type ShapeSafety string

const (
	ShapeReadOnly      ShapeSafety = "read_only"
	ShapeStateChanging ShapeSafety = "state_changing"
	ShapeDestructive   ShapeSafety = "destructive"
)

// OracleKind names the proof that would confirm a
// shape-plan entry.
type OracleKind string

const (
	// OracleCanaryPrivateValue: the owner's canary or
	// private value is observed in the other identity's
	// response. Read-only entries only.
	OracleCanaryPrivateValue OracleKind = "canary_private_value"
	// OracleStateChange: the owner's object is verified
	// changed from the owner side after the probe.
	OracleStateChange OracleKind = "state_change"
	// OracleStateAbsence: the owner's object is verified
	// absent from the owner side after the probe.
	// Destructive (DELETE) entries only.
	OracleStateAbsence OracleKind = "state_absence"
)

// Shape mutation kinds.
const (
	ShapeKindVerbSwap        = "shape_verb_swap"
	ShapeKindContentTypeSwap = "shape_content_type_swap"
)

// Body actions a shape-plan entry instructs.
const (
	BodyActionPreserve       = "preserve"        // same body kind, carried over
	BodyActionDrop           = "drop"            // no body sent (GET/DELETE target)
	BodyActionNone           = "none"            // no recorded body to carry
	BodyActionReencodeFields = "reencode_fields" // re-encode the ID fields in the target kind
	BodyActionRawPreserve    = "raw_preserve"    // same bytes, new content-type label
)

// Plan-size bounds. The default keeps a shape plan
// reviewable in one screen; the hard cap cannot be
// raised by options.
const (
	DefaultShapePlanCap = 24
	MaxShapePlanCap     = 32
)

// RequestShape is the recorded request shape a plan is
// built from. Path is a path (optionally with a query
// string), never an absolute URL: the allowlist decision
// belongs to the caller and is carried in Allowlisted,
// so this layer can refuse — never guess — scope.
// Fields optionally names the ID fields a structured
// re-encoding would carry; it is required to plan a
// structured target from a text body, where field
// extraction from raw bytes would be invented.
type RequestShape struct {
	Method      string
	Path        string
	ContentType string
	BodyKind    BodyKind
	Allowlisted bool
	Fields      []string
}

// ShapePlanOptions bounds and steers PlanShapeMutations.
type ShapePlanOptions struct {
	// MaxEntries caps the plan; <= 0 means
	// DefaultShapePlanCap, and values above
	// MaxShapePlanCap are clamped to it.
	MaxEntries int
	// OmitDestructive drops DELETE-tier entries instead
	// of planning them behind the operator gate.
	OmitDestructive bool
	// RequestedHeaderMutations names headers a caller
	// asked to mutate. Auth and framing headers are
	// refused by name; any other name is refused too —
	// this planner mutates no header except
	// Content-Type, which it adds itself.
	RequestedHeaderMutations []string
}

// OracleBinding is the expected proof for one entry:
// what must be observed, and what must not be accepted.
type OracleBinding struct {
	Kind        OracleKind
	ConfirmWhen string
	RejectWhen  string
}

// ShapePlanEntry is one planned single-variable
// mutation of a request shape.
type ShapePlanEntry struct {
	Kind            string
	OriginalMethod  string
	Method          string
	Path            string
	ContentType     string // target content type; "" when no body is sent
	BodyKind        BodyKind
	BodyAction      string
	HeaderMutations []string // nil, or ["Content-Type"] on content-type entries
	Safety          ShapeSafety
	AutoSafe        bool // read-only only; never true for DELETE
	OperatorGate    bool // explicit operator enablement required before sending
	RequiresCleanup bool // a cleanup/restore step must be planned with it
	BoundarySafe    bool // multipart target: fixed boundary, extended on collision
	Oracle          OracleBinding
	Rationale       string
}

// ShapeRefusal records one thing the planner refused to
// plan, and why. Refusals are part of the plan so an
// operator can see the boundary that was applied.
type ShapeRefusal struct {
	Code   string
	Detail string
}

// ShapePlan is the ordered, deduplicated result.
type ShapePlan struct {
	Entries  []ShapePlanEntry
	Refusals []ShapeRefusal
}

// shapeVerbTargets is the deterministic verb order:
// read-only first, then state-changing, destructive
// last. QUERY (RFC 10008: safe, idempotent, body-
// carrying) sits with the read-only tier. HEAD/OPTIONS
// are left to the exchange-level planner; TRACE and
// CONNECT are never proposed.
var shapeVerbTargets = []string{
	"GET", "QUERY", // read-only
	"POST", "PUT", "PATCH", // state-changing
	"DELETE", // destructive
}

// shapeContentTypeTargets is the deterministic
// content-type order: structured encodings first, the
// raw-label text probe, then multipart. The multipart
// essence is listed without parameters; the boundary
// is fixed at execution time (see BoundarySafe).
var shapeContentTypeTargets = []struct {
	essence string
	kind    BodyKind
}{
	{"application/json", BodyJSON},
	{"application/x-www-form-urlencoded", BodyForm},
	{"application/xml", BodyXML},
	{"text/plain", BodyText},
	{"multipart/form-data", BodyMultipart},
}

// shapeSafetyForVerb classifies a verb into the three
// tiers. Unknown verbs fail closed as destructive.
func shapeSafetyForVerb(method string) ShapeSafety {
	switch method {
	case "GET", "QUERY", "HEAD", "OPTIONS":
		return ShapeReadOnly
	case "POST", "PUT", "PATCH":
		return ShapeStateChanging
	default:
		return ShapeDestructive
	}
}

// shapePathTier classifies what a shape path itself
// would do regardless of verb (2026-12-25 lane N): a
// tunnelled verb in the query (_method=DELETE) or a
// destructive custom-action segment/carrier
// (/notes/42/delete, ?action=delete) makes even a GET
// entry state-changing or destructive — previously a
// QUERY entry over ?_method=DELETE planned read-only
// and AutoSafe. Returns "" when the path is inert.
func shapePathTier(path string) ShapeSafety {
	parts := splitURL(path)
	// Review 2026-12-26: a credential query/matrix
	// parameter rides every planned leg verbatim; such
	// an entry must never plan read-only AutoSafe.
	if credentialPairParams(parts.query) ||
		credentialMatrixParams(parts.path) {
		return ShapeStateChanging
	}
	for _, verb := range append(pairOverrideValues(parts.query),
		matrixOverrideValues(parts.path)...) {
		if !isSafeVerb(strings.ToUpper(strings.TrimSpace(verb))) {
			if strings.EqualFold(strings.TrimSpace(verb), "DELETE") {
				return ShapeDestructive
			}
			return ShapeStateChanging
		}
	}
	if urlDestructiveAction(path) {
		// Delete-shaped actions confirm by absence;
		// other state actions (share/approve/…) by
		// owner-side state change.
		for _, w := range fieldWords(path) {
			switch w {
			case "delete", "remove", "destroy", "wipe",
				"purge", "erase":
				return ShapeDestructive
			}
		}
		return ShapeStateChanging
	}
	return ""
}

func credentialPairParams(params string) bool {
	for _, pair := range strings.FieldsFunc(params,
		func(r rune) bool { return r == '&' || r == ';' }) {
		name, value, found := strings.Cut(pair, "=")
		if !found || value == "" {
			continue
		}
		for i := 0; i < 3; i++ {
			decoded, err := url.QueryUnescape(name)
			if err != nil || decoded == name {
				break
			}
			name = decoded
		}
		if credentialFieldName(strings.TrimSuffix(name, "[]")) {
			return true
		}
	}
	return false
}

func credentialMatrixParams(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if _, matrix, ok := strings.Cut(seg, ";"); ok &&
			credentialPairParams(matrix) {
			return true
		}
	}
	return false
}

// shapeEffectiveTier is the worse of the verb tier and
// the path tier.
func shapeEffectiveTier(method, path string) ShapeSafety {
	tier := shapeSafetyForVerb(method)
	rank := func(s ShapeSafety) int {
		switch s {
		case ShapeReadOnly:
			return 0
		case ShapeStateChanging:
			return 1
		case ShapeDestructive:
			return 2
		}
		return -1
	}
	if pt := shapePathTier(path); rank(pt) > rank(tier) {
		return pt
	}
	return tier
}

func shapeOracleFor(safety ShapeSafety) OracleBinding {
	switch safety {
	case ShapeReadOnly:
		return OracleBinding{
			Kind:        OracleCanaryPrivateValue,
			ConfirmWhen: "the owner's canary or private value is present in the other identity's response",
			RejectWhen:  "a bare 2xx, an empty body, or the other identity's own data confirms nothing",
		}
	case ShapeStateChanging:
		return OracleBinding{
			Kind:        OracleStateChange,
			ConfirmWhen: "the owner's object is verified changed when re-read from the owner side",
			RejectWhen:  "a bare 2xx or an echo of the probe body confirms nothing",
		}
	default:
		return OracleBinding{
			Kind:        OracleStateAbsence,
			ConfirmWhen: "the owner's object is verified absent when re-read from the owner side",
			RejectWhen:  "a bare 2xx/204 or a 404 on the probe itself confirms nothing",
		}
	}
}

// contentTypeEssence lower-cases and strips parameters.
func contentTypeEssence(contentType string) string {
	essence, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(essence))
}

// bodyKindForEssence maps a content-type essence to the
// body kind it implies, for the consistency check.
// ok is false for essences this layer does not model.
func bodyKindForEssence(essence string) (BodyKind, bool) {
	switch {
	case essence == "application/json" ||
		(strings.HasSuffix(essence, "+json") && len(essence) > len("+json")):
		return BodyJSON, true
	case essence == "application/x-www-form-urlencoded":
		return BodyForm, true
	case essence == "application/xml" || essence == "text/xml" ||
		(strings.HasSuffix(essence, "+xml") && len(essence) > len("+xml")):
		return BodyXML, true
	case essence == "text/plain":
		return BodyText, true
	case essence == "multipart/form-data":
		return BodyMultipart, true
	}
	return "", false
}

func validBodyKind(kind BodyKind) bool {
	switch kind {
	case BodyNone, BodyJSON, BodyForm, BodyXML, BodyText, BodyMultipart:
		return true
	}
	return false
}

// validShapePath reports whether path is a plannable
// object path: a single leading slash (never "//", which
// reads as an authority), no fragment, no backslash, no
// space or control bytes, and no "." / ".." segment
// (raw or percent-encoded) that would let the plan name
// a different object than the one recorded.
func validShapePath(path string) bool {
	if path == "" || path[0] != '/' || strings.HasPrefix(path, "//") ||
		strings.ContainsAny(path, "\\#") {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] <= 0x20 || path[i] == 0x7f {
			return false
		}
	}
	route, _, _ := strings.Cut(path, "?")
	for _, segment := range strings.Split(route, "/") {
		// Judge the segment a decoding stack sees (lane D
		// 2026-12-31): double-encoded dots (%252e%252e)
		// and a matrix suffix on a dot segment (..;,
		// %2e%2e;) name the parent object just as ".."
		// does, and planned entries before.
		name, _, _ := strings.Cut(segment, ";")
		for i := 0; i < 3; i++ {
			decoded, err := url.PathUnescape(name)
			if err != nil || decoded == name {
				break
			}
			name = decoded
		}
		if name == "." || name == ".." {
			return false
		}
	}
	return true
}

// authOrFramingHeader reports whether a header name
// (any case/underscore spelling) is one a mutation plan
// must never set: credentials, or framing/routing
// headers whose mutation is smuggling, not probing.
// It reuses the exchange layer's forbidden set.
func authOrFramingHeader(name string) bool {
	return forbiddenPlanHeaders[normalizeHeaderName(strings.TrimSpace(name))]
}

// PlanShapeMutations builds the verb-swap and
// content-type-swap plan for shape. It never sends
// traffic and never mutates auth headers. A shape that
// is not allowlisted, or whose method/path/body kind is
// unplannable or self-contradictory, yields zero
// entries and a named refusal — planning around an
// ambiguous baseline would invent the request under
// test.
func PlanShapeMutations(shape RequestShape, opts ShapePlanOptions) ShapePlan {
	var refusals []ShapeRefusal
	refuse := func(code, detail string) {
		refusals = append(refusals, ShapeRefusal{Code: code, Detail: detail})
	}

	// Header-mutation requests are judged first and
	// independently: even a refused shape reports that
	// its auth headers were not going to be touched.
	for _, name := range opts.RequestedHeaderMutations {
		if authOrFramingHeader(name) {
			refuse("auth_header_mutation_refused",
				fmt.Sprintf("header %q is never mutated by a mutation plan", shapeEcho(name)))
		} else {
			refuse("header_mutation_refused",
				fmt.Sprintf("header %q is not mutated by shape planning; only Content-Type is, on content-type entries", shapeEcho(name)))
		}
	}

	if !shape.Allowlisted {
		refuse("not_allowlisted",
			"shape is not marked allowlisted; no mutation is planned against a non-allowlisted shape")
		return ShapePlan{Refusals: refusals}
	}
	original := strings.ToUpper(strings.TrimSpace(shape.Method))
	if !plannableVerb(original) {
		refuse("unplannable_method",
			fmt.Sprintf("recorded method %q is not a plannable verb (TRACE/CONNECT and non-tokens are refused)", shapeEcho(shape.Method)))
		return ShapePlan{Refusals: refusals}
	}
	if !validShapePath(shape.Path) {
		refuse("unplannable_path",
			"path must be a single-slash object path without fragment, backslash, controls or dot segments")
		return ShapePlan{Refusals: refusals}
	}
	if !validBodyKind(shape.BodyKind) {
		refuse("unknown_body_kind",
			fmt.Sprintf("body kind %q is not one of none/json/form/xml/text/multipart", shapeEcho(string(shape.BodyKind))))
		return ShapePlan{Refusals: refusals}
	}
	essence := contentTypeEssence(shape.ContentType)
	if shape.BodyKind == BodyNone {
		if essence != "" {
			refuse("content_type_body_mismatch",
				"a body-less shape carrying a content type is an ambiguous baseline")
			return ShapePlan{Refusals: refusals}
		}
	} else {
		implied, modelled := bodyKindForEssence(essence)
		if essence == "" || !modelled || implied != shape.BodyKind {
			refuse("content_type_body_mismatch",
				fmt.Sprintf("content type %q does not match body kind %q; the baseline encoding is ambiguous",
					shapeEcho(shape.ContentType), shape.BodyKind))
			return ShapePlan{Refusals: refusals}
		}
	}

	var entries []ShapePlanEntry
	entries = append(entries, shapeVerbEntries(shape, original, opts)...)
	entries = append(entries, shapeContentTypeEntries(shape, original, essence, opts)...)

	// Safest first, verb swaps before content-type swaps
	// within a tier; stable, so the deterministic target
	// order inside each family survives.
	tier := func(s ShapeSafety) int {
		switch s {
		case ShapeReadOnly:
			return 0
		case ShapeStateChanging:
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if tier(entries[i].Safety) != tier(entries[j].Safety) {
			return tier(entries[i].Safety) < tier(entries[j].Safety)
		}
		return entries[i].Kind == ShapeKindVerbSwap &&
			entries[j].Kind != ShapeKindVerbSwap
	})

	entries = dedupeShapeEntries(entries)

	cap := opts.MaxEntries
	if cap <= 0 {
		cap = DefaultShapePlanCap
	}
	if cap > MaxShapePlanCap {
		cap = MaxShapePlanCap
	}
	if len(entries) > cap {
		refuse("plan_capped",
			fmt.Sprintf("plan truncated from %d to %d entries; safest entries kept, most dangerous dropped first",
				len(entries), cap))
		entries = entries[:cap]
	}
	return ShapePlan{Entries: entries, Refusals: refusals}
}

// shapeVerbEntries plans one entry per sensible target
// verb other than the recorded one.
func shapeVerbEntries(shape RequestShape, original string, opts ShapePlanOptions) []ShapePlanEntry {
	var out []ShapePlanEntry
	for _, verb := range shapeVerbTargets {
		if verb == original {
			continue
		}
		safety := shapeEffectiveTier(verb, shape.Path)
		if safety == ShapeDestructive && opts.OmitDestructive {
			continue
		}
		// QUERY is sensible only when there is something
		// to query with: a recorded body to carry, or a
		// query string already on the path. A body-less,
		// query-less QUERY would duplicate GET.
		if verb == "QUERY" && shape.BodyKind == BodyNone &&
			!strings.Contains(shape.Path, "?") {
			continue
		}
		e := ShapePlanEntry{
			Kind:           ShapeKindVerbSwap,
			OriginalMethod: original,
			Method:         verb,
			Path:           shape.Path,
			Safety:         safety,
			Oracle:         shapeOracleFor(safety),
		}
		switch {
		case verb == "GET" || verb == "DELETE":
			// A read probe must not smuggle the recorded
			// write payload, and a DELETE body is ignored
			// or rejected by most stacks; either way the
			// verb is the only variable.
			e.BodyKind = BodyNone
			if shape.BodyKind == BodyNone {
				e.BodyAction = BodyActionNone
			} else {
				e.BodyAction = BodyActionDrop
			}
		case shape.BodyKind == BodyNone:
			// Empty-body write probe: does the verb route
			// and authorise at all? No payload is invented.
			e.BodyKind = BodyNone
			e.BodyAction = BodyActionNone
		default:
			e.BodyKind = shape.BodyKind
			e.BodyAction = BodyActionPreserve
			e.ContentType = shape.ContentType
		}
		applyShapeGate(&e)
		e.Rationale = fmt.Sprintf(
			"verb swap %s -> %s: does the same object answer under %s when only %s was authorised?",
			original, verb, verb, original)
		out = append(out, e)
	}
	return out
}

// shapeContentTypeEntries plans one entry per target
// encoding other than the recorded essence. The method
// is unchanged, so safety follows the recorded verb.
func shapeContentTypeEntries(shape RequestShape, original, essence string, opts ShapePlanOptions) []ShapePlanEntry {
	if shape.BodyKind == BodyNone {
		return nil
	}
	safety := shapeEffectiveTier(original, shape.Path)
	if safety == ShapeDestructive && opts.OmitDestructive {
		return nil
	}
	var out []ShapePlanEntry
	for _, target := range shapeContentTypeTargets {
		if target.essence == essence {
			continue
		}
		e := ShapePlanEntry{
			Kind:            ShapeKindContentTypeSwap,
			OriginalMethod:  original,
			Method:          original,
			Path:            shape.Path,
			ContentType:     target.essence,
			BodyKind:        target.kind,
			HeaderMutations: []string{"Content-Type"},
			Safety:          safety,
			Oracle:          shapeOracleFor(safety),
		}
		switch {
		case target.kind == BodyText:
			// Same bytes, new label: does a parser bind
			// what the authoriser dismissed as text?
			e.BodyAction = BodyActionRawPreserve
		case shape.BodyKind == BodyText && len(shape.Fields) == 0:
			// Structured target from raw text with no
			// named fields would invent the field set.
			continue
		default:
			e.BodyAction = BodyActionReencodeFields
		}
		if target.kind == BodyMultipart {
			// The executor must use a fixed boundary and
			// extend it deterministically on collision
			// (the exchange layer's multipartEncoding
			// discipline), never a random one, so the
			// plan stays reproducible.
			e.BoundarySafe = true
			e.ContentType = "multipart/form-data"
		}
		applyShapeGate(&e)
		e.Rationale = fmt.Sprintf(
			"content-type swap %s -> %s: does the same object bind when the body arrives as %s?",
			essence, target.essence, target.kind)
		out = append(out, e)
	}
	return out
}

// applyShapeGate sets the gating fields from the safety
// tier. DELETE-tier entries are never AutoSafe and
// always need the operator gate plus a cleanup plan;
// state-changing entries are gated and cleanup-planned;
// only read-only entries are AutoSafe.
func applyShapeGate(e *ShapePlanEntry) {
	switch e.Safety {
	case ShapeReadOnly:
		e.AutoSafe = true
	case ShapeStateChanging:
		e.OperatorGate = true
		e.RequiresCleanup = true
	default:
		e.OperatorGate = true
		e.RequiresCleanup = true
		e.AutoSafe = false
	}
}

// dedupeShapeEntries removes exact duplicates (same
// kind, method, path, content type, body kind/action),
// order preserved.
func dedupeShapeEntries(entries []ShapePlanEntry) []ShapePlanEntry {
	seen := map[string]bool{}
	var out []ShapePlanEntry
	for _, e := range entries {
		key := strings.Join([]string{
			e.Kind, e.Method, e.Path, e.ContentType,
			string(e.BodyKind), e.BodyAction,
		}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out
}

// ValidateShapePlanEntry checks one entry against the
// shape-plan contract, so a hand-built or deserialised
// entry cannot understate its tier, claim AutoSafe for
// a write, bind the wrong oracle, or smuggle an auth
// header mutation past the planner.
func ValidateShapePlanEntry(e ShapePlanEntry) error {
	if e.Kind != ShapeKindVerbSwap && e.Kind != ShapeKindContentTypeSwap {
		return fmt.Errorf("shape plan entry kind %q is not a shape mutation kind", e.Kind)
	}
	if !plannableVerb(e.Method) || !plannableVerb(e.OriginalMethod) {
		return fmt.Errorf("shape plan entry verbs %q -> %q are not plannable", e.OriginalMethod, e.Method)
	}
	if !validShapePath(e.Path) {
		return fmt.Errorf("shape plan entry path is not a plannable object path")
	}
	if !validBodyKind(e.BodyKind) {
		return fmt.Errorf("shape plan entry body kind %q is unknown", e.BodyKind)
	}
	if want := shapeEffectiveTier(e.Method, e.Path); e.Safety != want {
		return fmt.Errorf("shape plan entry safety %q understates or overstates verb %s (want %q)",
			e.Safety, e.Method, want)
	}
	if e.Oracle.Kind != shapeOracleFor(e.Safety).Kind {
		return fmt.Errorf("shape plan entry oracle %q does not match its safety tier %q",
			e.Oracle.Kind, e.Safety)
	}
	if e.Safety == ShapeReadOnly {
		if e.OperatorGate || e.RequiresCleanup {
			return fmt.Errorf("read-only shape plan entry must not carry a write gate or cleanup")
		}
	} else {
		if e.AutoSafe {
			return fmt.Errorf("%s shape plan entry must never be auto-safe", e.Safety)
		}
		if !e.OperatorGate || !e.RequiresCleanup {
			return fmt.Errorf("%s shape plan entry requires the operator gate and a cleanup plan", e.Safety)
		}
	}
	for _, name := range e.HeaderMutations {
		if authOrFramingHeader(name) {
			return fmt.Errorf("shape plan entry must never mutate header %q", name)
		}
		if normalizeHeaderName(name) != "content-type" {
			return fmt.Errorf("shape plan entry may mutate only Content-Type, not %q", name)
		}
	}
	if e.Kind == ShapeKindVerbSwap && len(e.HeaderMutations) != 0 {
		return fmt.Errorf("verb-swap shape plan entry mutates no header")
	}
	if e.BodyKind == BodyMultipart && !e.BoundarySafe {
		return fmt.Errorf("multipart shape plan entry must be boundary-safe")
	}
	if e.BodyKind == BodyNone && e.ContentType != "" {
		return fmt.Errorf("body-less shape plan entry must not name a content type")
	}
	return nil
}

// shapeEcho folds a caller-supplied value for a refusal
// detail: controls neutralised (cleanName), parameters
// and assignments withheld (a content type's
// "; token=..." must never ride into a report), and
// length bounded. Refusals name the boundary; they do
// not republish the input.
func shapeEcho(value string) string {
	value = strings.TrimSpace(cleanName(value))
	if i := strings.IndexAny(value, ";="); i >= 0 {
		value = strings.TrimSpace(value[:i])
	}
	if len(value) > 64 {
		value = value[:64] + "..."
	}
	if value == "" {
		return "(withheld)"
	}
	return value
}
