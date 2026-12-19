// Package bulk is the bulk-endpoint inventory over a spec and
// recorded traffic: the fourth extra-session build of
// 2026-12-07, from the round-4 research note
// (hidden_files/research/bola-extra-research-20261207.md §1).
//
// SoundsCode's "Where it hides" names bulk endpoints that
// accept arrays of IDs as a second path to the same data: the
// reviewed GET /resource/:id route checks ownership per
// object, but the batch route that takes fifty IDs in one
// request may check once, or not at all, per item — and the
// caller cannot tell from outside, because a single 200 hides
// fifty per-item decisions. The question this module answers,
// from the spec plus the recordings, is per bulk operation:
//
//   - what shape is it (a bare array body, or an object with
//     an ids/*_ids array property; items as ID scalars or as
//     objects carrying an id field)?
//   - is there a single-item sibling (a GET detail operation
//     on the same collection), and does the bulk operation
//     declare the same authentication as its sibling — or
//     weaker?
//   - are per-item outcomes visible at all — does the spec
//     declare a 207 multi-status, was one observed, or did
//     the recordings show mixed statuses on the operation
//     (some 2xx, some 4xx)? When nothing shows per-item
//     outcomes, the server's per-item authorisation decisions
//     are unverifiable from outside: a flag, not a finding.
//
// The module is pure and offline: it parses an OpenAPI spec
// (JSON or YAML, via coverage.LoadSpec), matches recorded
// exchanges onto operations (via coverage.OperationForURL),
// and reads declared auth from specsecurity's inventory.
// $ref schemas under #/components/schemas are resolved one
// level at a time with a depth guard; allOf/anyOf/oneOf
// compositions are not followed and are documented as a
// limitation, not silently misread.
//
// Verdicts, two axes per bulk operation:
//   - auth: auth_matches_single / auth_weaker_than_single /
//     auth_stronger_than_single / no_single_sibling.
//   - visibility: partial_success_visible (a 207 is declared
//     or was observed, or the recordings show mixed statuses)
//     / per_item_auth_unverifiable (no 207 anywhere and no
//     mixed statuses — the per-item decisions are invisible)
//     / unexercised (no recording hit the operation, so the
//     traffic half is unknown; the spec half is still
//     reported).
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath rule. The
// module proves a bulk operation exists, what it declares,
// and whether per-item outcomes are visible. It cannot prove
// the server checks each item: that needs cross-identity
// probes (Week 3 traffic, stopped by the user) and the Week
// 4 oracle — replay the same batch as a second identity and
// see which items come back.
//
// Guardrails: pure and offline, spec + recorded exchanges
// only, no network I/O, inputs never mutated.
package bulk

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/specsecurity"
)

// Bulk shapes.
const (
	ShapeArrayBody   = "array-body"
	ShapeIDsProperty = "ids-property"
)

// Item kinds.
const (
	ItemIDScalars = "id-scalars"
	ItemIDObjects = "id-objects"
)

// Auth verdicts.
const (
	AuthMatches   = "auth_matches_single"
	AuthWeaker    = "auth_weaker_than_single"
	AuthStronger  = "auth_stronger_than_single"
	AuthNoSibling = "no_single_sibling"
)

// Visibility verdicts.
const (
	VisibilityVisible      = "partial_success_visible"
	VisibilityUnverifiable = "per_item_auth_unverifiable"
	VisibilityUnexercised  = "unexercised"
)

// BulkOp is one bulk operation declared in the spec, with its
// auth comparison against its single-item sibling and its
// per-item visibility from spec + recordings.
type BulkOp struct {
	Operation       models.Operation
	Shape           string
	ItemKind        string
	Sibling         *models.Operation // nil when no GET detail op shares the collection
	AuthVerdict     string
	Visibility      string
	Declared207     bool
	Observed207     bool
	MixedStatuses   bool
	Hits            int
	MaxBatch        int
	siblingAuthRank int
	siblingSchemes  []string
}

// safeMethod renders a spec-declared method for Detail:
// the first run of letters, uppercased. Anything after a
// control or separator is not a method and is dropped, so
// a hostile spec cannot forge log lines through it.
func safeMethod(method string) string {
	var b strings.Builder
	for _, r := range method {
		if !unicode.IsLetter(r) {
			break
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	if b.Len() == 0 {
		return "?"
	}
	return b.String()
}

// safeDetailPath renders a spec path for Detail: query and
// fragment dropped, control/format runes neutralised, and
// token-shaped segments folded via models.RedactPath.
func safeDetailPath(path string) string {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if i := strings.IndexFunc(path, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}); i >= 0 {
		path = path[:i]
	}
	return models.RedactPath(path)
}

// Detail explains the bulk operation in one sentence.
func (b BulkOp) Detail() string {
	sibling := "no single-item sibling exists in the spec, so the declared auth cannot be compared"
	if b.Sibling != nil {
		switch b.AuthVerdict {
		case AuthMatches:
			sibling = fmt.Sprintf("declares the same authentication as its single-item sibling %s %s", safeMethod(b.Sibling.Method), safeDetailPath(b.Sibling.Path))
		case AuthWeaker:
			sibling = fmt.Sprintf("declares WEAKER authentication than its single-item sibling %s %s — the batch route is the softer target", safeMethod(b.Sibling.Method), safeDetailPath(b.Sibling.Path))
		case AuthStronger:
			sibling = fmt.Sprintf("declares stronger authentication than its single-item sibling %s %s", safeMethod(b.Sibling.Method), safeDetailPath(b.Sibling.Path))
		}
	}
	visibility := ""
	switch b.Visibility {
	case VisibilityVisible:
		visibility = "per-item outcomes are visible (a 207 multi-status is declared or was observed, or the recordings show mixed statuses)"
	case VisibilityUnverifiable:
		visibility = "per-item outcomes are NOT visible — no 207 is declared or observed and no mixed statuses appear, so the server's per-item authorisation decisions cannot be checked from outside"
	default:
		visibility = "no recording exercised this operation, so the traffic half is unknown"
	}
	shape, itemKind := b.Shape, b.ItemKind
	if shape != ShapeArrayBody && shape != ShapeIDsProperty {
		shape = "unknown shape"
	}
	if itemKind != ItemIDScalars && itemKind != ItemIDObjects {
		itemKind = "unknown items"
	}
	return fmt.Sprintf("%s %s takes %s (%s); %s; %s", safeMethod(b.Operation.Method), safeDetailPath(b.Operation.Path), shape, itemKind, sibling, visibility)
}

// resolveSchema follows a #/components/schemas/<Name> $ref one
// level at a time, with a depth guard against reference
// cycles. It returns the resolved schema, or the original when
// the reference cannot be followed.
func resolveSchema(schema map[string]any, spec map[string]any, depth int) map[string]any {
	if depth <= 0 {
		return schema
	}
	ref, _ := schema["$ref"].(string)
	if !strings.HasPrefix(ref, "#/components/schemas/") {
		return schema
	}
	name := strings.TrimPrefix(ref, "#/components/schemas/")
	components, _ := spec["components"].(map[string]any)
	schemas, _ := components["schemas"].(map[string]any)
	target, _ := schemas[name].(map[string]any)
	if target == nil {
		return schema
	}
	return resolveSchema(target, spec, depth-1)
}

// requestBodySchema returns the operation's requestBody schema
// (the application/json content type preferred), resolved
// through $refs, or nil when the operation declares no
// request body schema.
// isIDsName reports whether a property/key names an ID
// array: ids, *_ids, or camelCase *Ids / Ids. Lookalikes
// without the capital boundary (valids, userids) do not.
func isIDsName(name string) bool {
	lowered := strings.ToLower(name)
	return lowered == "ids" || strings.HasSuffix(lowered, "_ids") ||
		strings.HasSuffix(name, "Ids") || strings.HasSuffix(name, "IDs")
}

// schemaType returns a schema's type, accepting the
// OpenAPI 3.1 array form (["integer","null"]): the first
// non-null entry wins.
func schemaType(schema map[string]any) string {
	switch v := schema["type"].(type) {
	case string:
		return v
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s != "null" {
				return s
			}
		}
	case []string:
		for _, s := range v {
			if s != "null" {
				return s
			}
		}
	}
	return ""
}

func requestBodySchema(op map[string]any, spec map[string]any) map[string]any {
	schemas := requestBodySchemas(op, spec)
	if len(schemas) == 0 {
		return nil
	}
	return schemas[0]
}

// requestBodySchemas returns every declared request-body
// schema in preference order: application/json first, then
// the remaining media types sorted. Analyze checks each in
// turn — an operation that accepts a bulk shape under any
// declared representation (vendor +json, json with
// parameters) is a bulk operation, and one representation's
// plain schema must not shadow another's bulk schema.
func requestBodySchemas(op map[string]any, spec map[string]any) []map[string]any {
	body, _ := op["requestBody"].(map[string]any)
	if body == nil {
		return nil
	}
	// A requestBody $ref to #/components/requestBodies/<Name>
	// resolves like a schema ref, depth-guarded.
	for depth := 0; depth < 5; depth++ {
		ref, _ := body["$ref"].(string)
		if !strings.HasPrefix(ref, "#/components/requestBodies/") {
			break
		}
		name := strings.TrimPrefix(ref, "#/components/requestBodies/")
		components, _ := spec["components"].(map[string]any)
		bodies, _ := components["requestBodies"].(map[string]any)
		target, _ := bodies[name].(map[string]any)
		if target == nil {
			return nil
		}
		body = target
	}
	content, _ := body["content"].(map[string]any)
	if content == nil {
		return nil
	}
	types := make([]string, 0, len(content))
	for ct := range content {
		if ct != "application/json" {
			types = append(types, ct)
		}
	}
	sort.Strings(types)
	types = append([]string{"application/json"}, types...)
	schemas := []map[string]any{}
	for _, ct := range types {
		media, _ := content[ct].(map[string]any)
		if media == nil {
			continue
		}
		schema, _ := media["schema"].(map[string]any)
		if schema == nil {
			continue
		}
		schemas = append(schemas, resolveSchema(schema, spec, 5))
	}
	return schemas
}

// itemKindOf names what an array's items are: ID scalars
// (integers/strings) or objects carrying an id field. "" when
// the items are neither — the array is data, not identifiers.
func itemKindOf(items map[string]any, spec map[string]any) string {
	items = resolveSchema(items, spec, 5)
	switch schemaType(items) {
	case "integer", "string":
		return ItemIDScalars
	case "object":
		props, _ := items["properties"].(map[string]any)
		if _, ok := props["id"]; ok {
			return ItemIDObjects
		}
	}
	return ""
}

// cappedBelowBatch reports whether an array schema declares
// maxItems < 2: such an array can never carry a batch, so
// flagging it would be a false positive. A non-numeric
// maxItems is malformed paperwork and caps nothing.
func cappedBelowBatch(schema map[string]any) bool {
	switch v := schema["maxItems"].(type) {
	case float64:
		return v < 2
	case int:
		return v < 2
	case int64:
		return v < 2
	case json.Number:
		f, err := v.Float64()
		return err == nil && f < 2
	}
	return false
}

// bulkShapeOf reports whether a requestBody schema is a bulk
// shape: a bare array of IDs, or an object with an ids/*_ids
// array property of IDs. allOf/anyOf/oneOf compositions are
// not followed — a limitation, documented, not misread.
func bulkShapeOf(schema map[string]any, spec map[string]any) (shape, itemKind string, ok bool) {
	if schema == nil {
		return "", "", false
	}
	schema = resolveSchema(schema, spec, 5)
	if schemaType(schema) == "array" {
		if cappedBelowBatch(schema) {
			return "", "", false
		}
		items, _ := schema["items"].(map[string]any)
		if items == nil {
			return "", "", false
		}
		if kind := itemKindOf(items, spec); kind != "" {
			return ShapeArrayBody, kind, true
		}
		return "", "", false
	}
	props, _ := schema["properties"].(map[string]any)
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		raw := props[name]
		if !isIDsName(name) {
			continue
		}
		prop, _ := raw.(map[string]any)
		if prop != nil {
			prop = resolveSchema(prop, spec, 5)
		}
		if prop == nil || schemaType(prop) != "array" || cappedBelowBatch(prop) {
			continue
		}
		items, _ := prop["items"].(map[string]any)
		if items == nil {
			continue
		}
		if kind := itemKindOf(items, spec); kind != "" {
			return ShapeIDsProperty, kind, true
		}
	}
	return "", "", false
}

// declares207 reports whether the operation's responses
// declare a 207 multi-status.
func declares207(op map[string]any) bool {
	responses, _ := op["responses"].(map[string]any)
	if responses == nil {
		return false
	}
	_, ok := responses["207"]
	return ok
}

// operationDetails returns the raw operation object for a
// (method, path) pair in a parsed spec, or nil.
func operationDetails(spec map[string]any, method, path string) map[string]any {
	paths, _ := spec["paths"].(map[string]any)
	item, _ := paths[path].(map[string]any)
	if item == nil {
		return nil
	}
	details, _ := item[strings.ToLower(method)].(map[string]any)
	return details
}

// collectionPrefix returns the path segments up to the bulk
// route's collection: the last segment is dropped when it is
// a verb word (batch, bulk, ...), so POST /api/documents/batch
// and GET /api/documents/{id} share the prefix /api/documents.
func collectionPrefix(path string) string {
	segments := []string{}
	for _, seg := range strings.Split(path, "/") {
		if seg != "" {
			segments = append(segments, seg)
		}
	}
	isVerb := func(s string) bool {
		lowered := strings.ToLower(s)
		if lowered == "batch" || lowered == "bulk" || lowered == "multi" || lowered == "mass" {
			return true
		}
		// Delimited verb compounds (batch-jobs,
		// bulk-delete, deleteBulk) are verb segments;
		// a name merely containing the letters with no
		// word boundary (bulkhead, batchjobs) is a
		// collection, not a verb.
		for _, verb := range []string{"bulk", "batch"} {
			if rest, ok := strings.CutPrefix(lowered, verb); ok && rest != "" &&
				(rest[0] == '-' || rest[0] == '_' || (s[len(verb)] >= 'A' && s[len(verb)] <= 'Z')) {
				return true
			}
			if rest, ok := strings.CutSuffix(lowered, verb); ok && rest != "" &&
				(rest[len(rest)-1] == '-' || rest[len(rest)-1] == '_' ||
					(s[len(s)-len(verb)] >= 'A' && s[len(s)-len(verb)] <= 'Z')) {
				return true
			}
		}
		return false
	}
	for len(segments) > 0 {
		last := segments[len(segments)-1]
		if strings.HasPrefix(last, "{") || !isVerb(last) {
			break
		}
		segments = segments[:len(segments)-1]
	}
	return "/" + strings.Join(segments, "/")
}

// findSibling returns the GET detail operation on the same
// collection as a bulk operation: same prefix, one {param}
// segment after it. Nil when the spec declares no such
// operation.
func findSibling(operations []models.Operation, bulk models.Operation) *models.Operation {
	prefix := collectionPrefix(bulk.Path)
	// Root bulk route (/batch): the sibling is /{id}, so
	// the join prefix is "/" itself, not "//".
	join := prefix + "/"
	if prefix == "/" {
		join = "/"
	}
	for i := range operations {
		op := &operations[i]
		if op.Method != "GET" {
			continue
		}
		if !strings.HasPrefix(op.Path, join) {
			continue
		}
		rest := strings.TrimPrefix(op.Path, join)
		if strings.HasPrefix(rest, "{") && !strings.Contains(rest, "/") {
			return op
		}
	}
	return nil
}

// authRank orders declared-auth states: secured and global
// (the spec's top-level security applies) count as protected,
// public is an explicit opt-out, undeclared is unwritten.
func authRank(state string) int {
	switch state {
	case "secured", "global":
		return 3
	case "public":
		return 1
	default: // "undeclared"
		return 0
	}
}

// coversSchemes reports whether every scheme the sibling
// requires is also required by the bulk operation.
func coversSchemes(bulkSchemes, siblingSchemes []string) bool {
	have := map[string]bool{}
	for _, s := range bulkSchemes {
		have[s] = true
	}
	for _, s := range siblingSchemes {
		if !have[s] {
			return false
		}
	}
	return true
}

// securityAlternatives returns an operation's declared
// security requirement as OR-of-AND alternatives: each
// alternative is the set of scheme/scope requirements that
// must all hold (an empty set is optional/public auth).
// The operation's own `security` wins; absent that, the
// spec's global requirement applies. ok is false when
// nothing readable is declared (undeclared or malformed),
// leaving the caller to fall back on the rank comparison.
func securityAlternatives(op, spec map[string]any) ([][]string, bool) {
	raw, present := op["security"]
	if !present {
		raw, present = spec["security"]
		if !present {
			return nil, false
		}
	}
	req, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	if len(req) == 0 {
		return [][]string{{}}, true // declared public
	}
	alternatives := make([][]string, 0, len(req))
	for _, entry := range req {
		alt, ok := entry.(map[string]any)
		if !ok {
			return nil, false
		}
		set := []string{}
		for name, scopesRaw := range alt {
			if strings.TrimSpace(name) == "" {
				return nil, false
			}
			scopes, ok := scopesRaw.([]any)
			if !ok {
				return nil, false
			}
			if len(scopes) == 0 {
				set = append(set, name)
			}
			for _, scope := range scopes {
				s, ok := scope.(string)
				if !ok {
					return nil, false
				}
				set = append(set, name+"\x00"+s)
			}
		}
		sort.Strings(set)
		alternatives = append(alternatives, set)
	}
	return alternatives, true
}

// compareAlternatives orders two OR-of-AND requirements:
// bulk is weaker when some bulk alternative requires
// nothing the sibling always requires (no sibling
// alternative is a subset of it) — that alternative is a
// softer way in. Stronger keeps the module's established
// meaning (a rank gap, here: the sibling admits
// unauthenticated access and the bulk op does not); a
// bulk op that merely requires a superset still matches.
func compareAlternatives(bulk, sibling [][]string) string {
	subset := func(a, b []string) bool { // a ⊆ b
		have := map[string]bool{}
		for _, s := range b {
			have[s] = true
		}
		for _, s := range a {
			if !have[s] {
				return false
			}
		}
		return true
	}
	covered := func(alts, by [][]string) bool {
		for _, alt := range alts {
			ok := false
			for _, other := range by {
				if subset(other, alt) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		return true
	}
	hasEmpty := func(alts [][]string) bool {
		for _, alt := range alts {
			if len(alt) == 0 {
				return true
			}
		}
		return false
	}
	switch {
	case !covered(bulk, sibling):
		return AuthWeaker
	case hasEmpty(sibling) && !hasEmpty(bulk):
		return AuthStronger
	default:
		return AuthMatches
	}
}

// batchSize returns the largest array of IDs in a request
// body: an array under an `ids` / `*_ids` key, or an array of
// objects each carrying an `id` field. Zero when the body
// carries no ID array — mirroring secondpath's rule, which
// this module reuses for the recordings half.
// maxBatchBodyScan caps recorded-body parsing, matching
// the codebase's 1 MiB body-scan convention: a hostile
// recording must not make every exchange parse unbounded
// JSON. Over-cap bodies are unmeasured (0), not parsed.
const maxBatchBodyScan = 1 << 20

func batchSize(body string) int {
	if body == "" || len(body) > maxBatchBodyScan {
		return 0
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return 0
	}
	best := 0
	if arr, ok := parsed.([]any); ok {
		// Bare-array body: IDs directly, or objects
		// carrying id.
		if n := idArrayLen(arr, "ids"); n > best {
			best = n
		}
		if n := idArrayLen(arr, ""); n > best {
			best = n
		}
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth <= 0 {
			return
		}
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				item := v.Values[key]
				if arr, ok := item.([]any); ok {
					if n := idArrayLen(arr, key); n > best {
						best = n
					}
				}
				walk(item, depth-1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth-1)
			}
		}
	}
	walk(parsed, 64)
	return best
}

// idArrayLen counts the IDs in one JSON array: every element
// an ID-shaped scalar under an ids/*_ids key, or every element
// an object with an `id` field.
func idArrayLen(arr []any, key string) int {
	if len(arr) == 0 {
		return 0
	}
	if isIDsName(key) {
		for _, item := range arr {
			if _, ok := idString(item); !ok {
				return 0
			}
		}
		return len(arr)
	}
	count := 0
	for _, item := range arr {
		obj, ok := item.(*jsonx.Object)
		if !ok {
			return 0
		}
		if _, ok := obj.Values["id"]; !ok {
			return 0
		}
		count++
	}
	return count
}

// idString renders a JSON value as an ID candidate when it is
// a string or an integer.
func idString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		s := v.String()
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return s, true
		}
		// Integers beyond int64 (snowflake IDs) are
		// still IDs, as are integral values in float
		// or exponent notation (2.0, 2e3); a genuinely
		// fractional value is not an ID.
		if digits := strings.TrimPrefix(s, "-"); digits != "" &&
			strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
			return s, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil &&
			!math.IsInf(f, 0) && math.Trunc(f) == f {
			return s, true
		}
		return "", false
	default:
		return "", false
	}
}

// Analyze inventories the bulk operations declared in a parsed
// spec, in spec (path, method) order, with the auth comparison
// against each operation's single-item sibling and the
// per-item visibility from spec + recordings.
func Analyze(spec map[string]any, exchanges []models.Exchange) []BulkOp {
	operations := coverage.SpecOperations(spec)
	inventory := specsecurity.SpecSecurityInventory(spec)
	authByOp := map[string]models.OperationSecurity{}
	for _, entry := range inventory {
		authByOp[entry.Method+" "+entry.Path] = entry
	}
	// Recordings half: match exchanges onto operations.
	type traffic struct {
		hits        int
		maxBatch    int
		observed207 bool
		saw2xx      bool
		saw4xx      bool
	}
	byOp := map[string]*traffic{}
	for _, ex := range exchanges {
		op := coverage.OperationForURL(operations, ex.Method, ex.URL)
		if op == nil {
			continue
		}
		key := op.Method + " " + op.Path
		t, ok := byOp[key]
		if !ok {
			t = &traffic{}
			byOp[key] = t
		}
		t.hits++
		if n := batchSize(ex.RequestBody); n > t.maxBatch {
			t.maxBatch = n
		}
		if ex.Status == 207 {
			t.observed207 = true
		}
		if ex.Status >= 200 && ex.Status < 300 {
			t.saw2xx = true
		}
		if ex.Status >= 400 && ex.Status < 500 {
			t.saw4xx = true
		}
	}

	out := []BulkOp{}
	for _, op := range operations {
		method := strings.ToUpper(op.Method)
		if method != "POST" && method != "PUT" && method != "PATCH" {
			continue
		}
		details := operationDetails(spec, method, op.Path)
		var shape, itemKind string
		ok := false
		for _, schema := range requestBodySchemas(details, spec) {
			if shape, itemKind, ok = bulkShapeOf(schema, spec); ok {
				break
			}
		}
		if !ok {
			continue
		}
		b := BulkOp{
			Operation:   op,
			Shape:       shape,
			ItemKind:    itemKind,
			Declared207: declares207(details),
		}
		if t := byOp[op.Method+" "+op.Path]; t != nil {
			b.Hits = t.hits
			b.MaxBatch = t.maxBatch
			b.Observed207 = t.observed207
			b.MixedStatuses = t.saw2xx && t.saw4xx
		}
		// Auth comparison against the single-item sibling.
		if sib := findSibling(operations, op); sib != nil {
			sibCopy := *sib
			b.Sibling = &sibCopy
			bulkAuth := authByOp[op.Method+" "+op.Path]
			sibAuth := authByOp[sib.Method+" "+sib.Path]
			b.siblingAuthRank = authRank(sibAuth.State)
			b.siblingSchemes = sibAuth.Schemes
			bulkRank := authRank(bulkAuth.State)
			// When both sides declare readable
			// requirements, compare the full
			// OR-of-AND alternatives (scopes
			// included): the rank/first-alternative
			// view misses a weaker extra
			// alternative and misorders optional
			// vs public. Undeclared/malformed
			// sides fall back on rank + coverage.
			bulkAlts, bulkOK := securityAlternatives(details, spec)
			sibAlts, sibOK := securityAlternatives(
				operationDetails(spec, sib.Method, sib.Path), spec)
			switch {
			case bulkOK && sibOK:
				b.AuthVerdict = compareAlternatives(bulkAlts, sibAlts)
			case bulkRank < b.siblingAuthRank:
				b.AuthVerdict = AuthWeaker
			case bulkRank > b.siblingAuthRank:
				b.AuthVerdict = AuthStronger
			case !coversSchemes(bulkAuth.Schemes, sibAuth.Schemes):
				b.AuthVerdict = AuthWeaker
			default:
				b.AuthVerdict = AuthMatches
			}
		} else {
			b.AuthVerdict = AuthNoSibling
		}
		// Per-item visibility.
		switch {
		case b.Hits == 0:
			b.Visibility = VisibilityUnexercised
		case b.Declared207 || b.Observed207 || b.MixedStatuses:
			b.Visibility = VisibilityVisible
		default:
			b.Visibility = VisibilityUnverifiable
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Operation.Path != out[j].Operation.Path {
			return out[i].Operation.Path < out[j].Operation.Path
		}
		return out[i].Operation.Method < out[j].Operation.Method
	})
	return out
}
