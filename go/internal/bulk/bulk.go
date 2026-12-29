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
// and reads declared auth from the operation objects
// themselves (an inventory keyed by folded path cannot
// tell /api/123/batch from /api/{id}/batch).
// $ref schemas under #/components/schemas are resolved one
// level at a time with a depth guard; allOf/anyOf/oneOf
// compositions are not followed and are documented as a
// limitation, not silently misread.
//
// Verdicts, two axes per bulk operation:
//   - auth: auth_matches_single / auth_weaker_than_single /
//     auth_stronger_than_single / no_single_sibling.
//   - visibility: partial_success_visible (a 207 is declared
//     or was observed, or the recordings show mixed success
//     and per-item failure statuses — a whole-request
//     401/403/405/429 failure for an identity that also
//     succeeded does not count)
//     / per_item_auth_unverifiable (no 207 anywhere and no
//     per-item mixed statuses — the decisions are invisible)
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
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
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
		if !unicode.IsLetter(r) || b.Len() >= 32 {
			break
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	if b.Len() == 0 {
		return "?"
	}
	return b.String()
}

// secretSegment reports a credential-shaped segment the
// shared folder does not fold (2026-12-25): provider key
// prefixes and AKIA/ASIA/AIza key IDs at key length, as
// shadow already treats them. An AKIA… segment printed
// verbatim in BulkOp.Operation.Path and Detail before.
// The bare-letter prefixes need a separator-free
// alphanumeric run, so asia-pacific stays a route word.
func secretSegment(seg string) bool {
	lowered := strings.ToLower(seg)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
		"xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-",
		"whsec_", "npm_", "pypi-", "-----begin",
	} {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	if strings.HasPrefix(lowered, "hf_") && len(seg) >= 20 {
		return true
	}
	if len(seg) >= 16 {
		for _, prefix := range []string{"akia", "asia", "aiza"} {
			if !strings.HasPrefix(lowered, prefix) {
				continue
			}
			alnum := true
			for i := 0; i < len(seg); i++ {
				c := seg[i]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
					c >= '0' && c <= '9') {
					alnum = false
					break
				}
			}
			if alnum {
				return true
			}
		}
	}
	return false
}

// sanitizeOperation renders a spec operation safe to carry
// on a BulkOp: the returned struct is printed by callers,
// so a secret-shaped path segment or operationId must not
// ride through raw (2026-12-25). Normal operations render
// unchanged.
func sanitizeOperation(op models.Operation) models.Operation {
	op.Path = safeDetailPath(op.Path)
	if secretSegment(op.OperationID) ||
		models.IsTokenPathSegment(op.OperationID) {
		op.OperationID = "{redacted}"
	} else {
		op.OperationID = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, op.OperationID)
	}
	return op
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
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if secretSegment(part) {
			parts[i] = "{redacted}"
		}
	}
	path = models.RedactPath(strings.Join(parts, "/"))
	if runes := []rune(path); len(runes) > 512 {
		path = string(runes[:512]) + "…"
	}
	return path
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
		default:
			sibling = fmt.Sprintf("has single-item sibling %s %s", safeMethod(b.Sibling.Method), safeDetailPath(b.Sibling.Path))
		}
	}
	visibility := ""
	// Evidence guards (2026-12-26 review): a hand-built entry
	// whose own counts refute its visibility asserts nothing.
	effectiveVisibility := b.Visibility
	switch {
	case effectiveVisibility == VisibilityVisible &&
		!b.Declared207 && !b.Observed207 && !b.MixedStatuses:
		effectiveVisibility = VisibilityUnexercised
	case effectiveVisibility == VisibilityUnverifiable && b.Hits <= 0:
		effectiveVisibility = VisibilityUnexercised
	}
	switch effectiveVisibility {
	case VisibilityVisible:
		visibility = "per-item outcomes are visible (a 207 multi-status is declared or was observed, or the recordings show mixed success and per-item failure statuses)"
	case VisibilityUnverifiable:
		visibility = "per-item outcomes are NOT visible — no 207 is declared or observed and no per-item mixed statuses appear, so the server's per-item authorisation decisions cannot be checked from outside"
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
		// JSON-pointer escapes (~1, ~0) and percent-encoding
		// name the same component: Doc~1Ids is "Doc/Ids".
		target, _ = schemas[unescapeRefName(name)].(map[string]any)
	}
	if target == nil {
		return schema
	}
	return resolveSchema(target, spec, depth-1)
}

// unescapeRefName decodes a $ref component name: JSON
// pointer escapes first (~1 -> /, ~0 -> ~), then
// percent-encoding. A name that does not decode is
// returned as written.
func unescapeRefName(name string) string {
	name = strings.ReplaceAll(name, "~1", "/")
	name = strings.ReplaceAll(name, "~0", "~")
	if decoded, err := url.PathUnescape(name); err == nil {
		return decoded
	}
	return name
}

// requestBodySchema returns the operation's requestBody schema
// (the application/json content type preferred), resolved
// through $refs, or nil when the operation declares no
// request body schema.
// isIDsName reports whether a property/key names an ID
// array: ids, *_ids, or camelCase *Ids / Ids, and the
// type-named spellings (document_uuids, documentUuids,
// guids — 2026-12-29 second pass). Lookalikes without
// the capital boundary (valids, userids) do not.
func isIDsName(name string) bool {
	lowered := strings.ToLower(name)
	if lowered == "uuid" || lowered == "uuids" ||
		strings.HasSuffix(lowered, "_uuids") ||
		strings.HasSuffix(name, "Uuids") || strings.HasSuffix(name, "UUIDs") ||
		lowered == "guid" || lowered == "guids" ||
		strings.HasSuffix(lowered, "_guids") ||
		strings.HasSuffix(name, "Guids") || strings.HasSuffix(name, "GUIDs") {
		return true
	}
	// A singular "id"/"_id" carrying an ARRAY is the same
	// bulk shape ({"id":[1,2,3]}); the array check at the
	// call site keeps a scalar id property out.
	return lowered == "id" || lowered == "_id" ||
		lowered == "ids" || strings.HasSuffix(lowered, "_ids") ||
		strings.HasSuffix(name, "Ids") || strings.HasSuffix(name, "IDs") ||
		lowered == "id_list" || strings.HasSuffix(lowered, "_id_list") ||
		strings.HasSuffix(name, "IdList") || strings.HasSuffix(name, "idList") || strings.HasSuffix(name, "IDsList") ||
		strings.HasSuffix(name, "IdsList") || strings.HasSuffix(name, "idsList") || lowered == "ids_list" ||
		lowered == "id_array" || lowered == "ids_array" ||
		strings.HasSuffix(lowered, "_id_array") || strings.HasSuffix(lowered, "_ids_array") ||
		strings.HasSuffix(name, "IdArray") || strings.HasSuffix(name, "IdsArray") ||
		strings.HasSuffix(name, "idArray") || strings.HasSuffix(name, "idsArray")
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
			target, _ = bodies[unescapeRefName(name)].(map[string]any)
		}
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
	if schemaType(items) == "" {
		// A typeless item schema can still declare ID
		// scalars: format uuid implies a string ID, and
		// an enum/const of strings or numbers is a closed
		// set of ID values.
		if format, _ := items["format"].(string); format == "uuid" {
			return ItemIDScalars
		}
		if values, ok := items["enum"].([]any); ok && len(values) > 0 {
			scalars := true
			for _, v := range values {
				if !idScalarValue(v) {
					scalars = false
					break
				}
			}
			if scalars {
				return ItemIDScalars
			}
		}
		if v, ok := items["const"]; ok && idScalarValue(v) {
			return ItemIDScalars
		}
	}
	switch schemaType(items) {
	case "integer", "number", "string":
		// "number" items are numeric IDs declared
		// loosely; recorded integral values already
		// count as IDs in batchSize.
		return ItemIDScalars
	case "object", "":
		// A typeless schema carrying properties is an
		// object schema with the type left implicit.
		// The id field itself must be ID-shaped: an
		// object/array/boolean "id" identifies nothing.
		props, _ := items["properties"].(map[string]any)
		for _, field := range []string{"id", "_id"} {
			raw, ok := props[field]
			if !ok {
				continue
			}
			idSchema, _ := raw.(map[string]any)
			if idSchema == nil {
				return ItemIDObjects // declared, shape unreadable
			}
			switch schemaType(resolveSchema(idSchema, spec, 5)) {
			case "integer", "number", "string", "":
				return ItemIDObjects
			}
		}
	}
	return ""
}

// idScalarValue reports whether a schema enum/const value
// is an ID-shaped scalar (non-empty string or a number).
func idScalarValue(v any) bool {
	switch n := v.(type) {
	case string:
		return n != ""
	case float64:
		return !math.IsNaN(n) && !math.IsInf(n, 0)
	case int, int64, uint64, json.Number:
		return true
	}
	return false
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
	if schemaType(schema) == "array" ||
		(schemaType(schema) == "" && schema["items"] != nil && schema["properties"] == nil) {
		// A typeless schema carrying items (and no
		// properties) is an array schema with the type
		// left implicit.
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
	if t := schemaType(schema); t != "object" && t != "" {
		// A string/integer schema carrying a stray
		// properties map is malformed paperwork, not
		// an object with an ids property.
		return "", "", false
	}
	if kind, ok := idsPropertyKind(schema, spec, 4); ok {
		return ShapeIDsProperty, kind, true
	}
	return "", "", false
}

// idsPropertyKind finds an ids/*_ids array property in an
// object schema, searching nested wrapper objects too
// ({"filter":{"ids":[...]}} — the recordings half already
// counts nested ids arrays in batchSize, so the spec half
// must inventory the operation they belong to). Depth is
// bounded: a self-referential schema map cannot loop.
func idsPropertyKind(schema map[string]any, spec map[string]any, depth int) (string, bool) {
	if depth <= 0 {
		return "", false
	}
	schema = resolveSchema(schema, spec, 5)
	if t := schemaType(schema); t != "object" && t != "" {
		return "", false
	}
	props, _ := schema["properties"].(map[string]any)
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		prop, _ := props[name].(map[string]any)
		if prop != nil {
			prop = resolveSchema(prop, spec, 5)
		}
		if prop == nil || cappedBelowBatch(prop) ||
			(schemaType(prop) != "array" &&
				!(schemaType(prop) == "" && prop["items"] != nil)) {
			continue
		}
		items, _ := prop["items"].(map[string]any)
		if items == nil {
			continue
		}
		kind := itemKindOf(items, spec)
		// An ids-named property may carry ID scalars or
		// id-objects; under any other name only an
		// array of id-objects is a batch shape
		// ({"items":[{"id":1}]}, which the recordings
		// half already counts) — a scalar array under
		// a plain name (tags) is not (2026-12-28).
		if kind != "" && (isIDsName(name) || kind == ItemIDObjects) {
			return kind, true
		}
	}
	for _, name := range names {
		prop, _ := props[name].(map[string]any)
		if prop == nil {
			continue
		}
		if kind, ok := idsPropertyKind(prop, spec, depth-1); ok {
			return kind, true
		}
		// An array-of-objects wrapper carries the ids
		// array one level down ({"requests":[{"ids":[…]}]},
		// which batchSize already counts): recurse into
		// the items schema too (2026-12-29).
		prop = resolveSchema(prop, spec, 5)
		if schemaType(prop) == "array" ||
			(schemaType(prop) == "" && prop["items"] != nil) {
			if items, _ := prop["items"].(map[string]any); items != nil {
				if kind, ok := idsPropertyKind(items, spec, depth-1); ok {
					return kind, true
				}
			}
		}
	}
	return "", false
}

// declares207 reports whether the operation's responses
// declare a 207 multi-status.
func declares207(op map[string]any) bool {
	responses, _ := op["responses"].(map[string]any)
	if responses == nil {
		return false
	}
	for key := range responses {
		if strings.TrimSpace(key) == "207" {
			return true
		}
	}
	return false
}

// operationDetails returns the raw operation object for a
// (method, path) pair in a parsed spec, or nil.
func operationDetails(spec map[string]any, method, path string) map[string]any {
	paths, _ := spec["paths"].(map[string]any)
	item, _ := paths[path].(map[string]any)
	if item == nil {
		// coverage.SpecOperations trims path keys, so a
		// padded spec key (" /api/docs/batch ") reaches
		// here trimmed; match it back deterministically.
		keys := make([]string, 0, len(paths))
		for key := range paths {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if strings.TrimSpace(key) == path {
				item, _ = paths[key].(map[string]any)
				break
			}
		}
	}
	if item == nil {
		return nil
	}
	if details, _ := item[strings.ToLower(method)].(map[string]any); details != nil {
		return details
	}
	// coverage accepts any method-key spelling ("Post",
	// "POST"); the details lookup must too.
	keys := make([]string, 0, len(item))
	for key := range item {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		// coverage recognises method keys under any
		// case/padding spelling (" post ", control or
		// format padding); the details lookup must too,
		// or a padded bulk operation is inventoried by
		// coverage and then silently dropped here.
		trimmed := strings.TrimFunc(key, func(r rune) bool {
			return unicode.IsControl(r) || unicode.IsSpace(r) ||
				unicode.Is(unicode.Cf, r)
		})
		if strings.EqualFold(trimmed, method) {
			details, _ := item[key].(map[string]any)
			return details
		}
	}
	return nil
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
		for _, verb := range []string{"bulk", "batch", "mass", "multi"} {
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
func findSibling(operations []models.Operation, bulk models.Operation, authRankOf func(models.Operation) int) *models.Operation {
	// A bulk operation on the detail path itself
	// (POST /api/docs/{id} carrying an ID array) has the
	// GET on that same path as its single-item sibling.
	if strings.HasSuffix(strings.TrimSuffix(bulk.Path, "/"), "}") {
		for i := range operations {
			if operations[i].Method == "GET" &&
				strings.TrimSuffix(operations[i].Path, "/") ==
					strings.TrimSuffix(bulk.Path, "/") {
				return &operations[i]
			}
		}
	}
	prefix := collectionPrefix(bulk.Path)
	// Root bulk route (/batch): the sibling is /{id}, so
	// the join prefix is "/" itself, not "//".
	join := prefix + "/"
	if prefix == "/" {
		join = "/"
	}
	var best *models.Operation
	bestRank := -1
	for i := range operations {
		op := &operations[i]
		if op.Method != "GET" {
			continue
		}
		if !strings.HasPrefix(op.Path, join) {
			continue
		}
		rest := strings.TrimSuffix(strings.TrimPrefix(op.Path, join), "/")
		// The detail segment must be a well-formed
		// {param}: an unclosed "{id" or empty "{}"
		// segment is not a detail route. A suffix
		// after the closing brace ({id}.json) stays
		// a detail route.
		wellFormed := false
		if strings.HasPrefix(rest, "{") && !strings.Contains(rest, "/") {
			if close := strings.Index(rest, "}"); close > 1 &&
				!strings.ContainsAny(rest[1:close], "{}") {
				wellFormed = true
			}
		}
		if wellFormed {
			// Several detail routes can share the
			// collection ({id} public, {slug} secured):
			// compare against the strongest-auth one, so
			// a public twin cannot mask a weaker batch
			// route. Ties keep spec order.
			rank := 0
			if authRankOf != nil {
				rank = authRankOf(*op)
			}
			if best == nil || rank > bestRank {
				best, bestRank = op, rank
			}
		}
	}
	return best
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
			name = strings.TrimSpace(name)
			if name == "" {
				return nil, false
			}
			scopes, ok := scopesRaw.([]any)
			if !ok {
				return nil, false
			}
			// Length-prefixed composite: a scheme name
			// or scope carrying a NUL byte must not
			// forge another scheme/scope pair
			// ("a\x00b" with no scopes vs scheme "a"
			// scoped "b" compared equal before).
			kept := 0
			for _, scope := range scopes {
				s, ok := scope.(string)
				if !ok {
					return nil, false
				}
				// A blank scope names no scope: oauth:[""]
				// is oauth with no scopes, not a distinct
				// requirement that reads weaker than the
				// sibling's oauth:[].
				if s = strings.TrimSpace(s); s == "" {
					continue
				}
				kept++
				set = append(set, fmt.Sprintf("%d:%s\x00%s", len(name), name, s))
			}
			if kept == 0 {
				set = append(set, fmt.Sprintf("%d:%s", len(name), name))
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
	// Padding and repeated BOMs ride in front of
	// recorded JSON often enough that one TrimPrefix
	// is not enough.
	for {
		trimmed := strings.TrimPrefix(strings.TrimSpace(body), "\ufeff")
		if trimmed == body {
			break
		}
		body = trimmed
	}
	if body == "" || len(body) > maxBatchBodyScan {
		return 0
	}
	// Duplicate keys judged worst-first: parsers
	// disagree on first vs last, so every occurrence of
	// an ids array is read and the largest counts
	// (2026-12-28; apicost/amplify duplicate rule). A
	// last-wins parse measured {"ids":[1..5],"ids":[6]}
	// as a batch of one.
	root, err := parseDupJSON(body)
	if err != nil {
		return 0
	}
	best := 0
	if root.kind == 'a' {
		// Bare-array body: IDs directly, or objects
		// carrying id.
		if n := dupIDArrayLen(root, "ids"); n > best {
			best = n
		}
		if n := dupIDArrayLen(root, ""); n > best {
			best = n
		}
	}
	var walk func(node *dupNode, depth int)
	walk = func(node *dupNode, depth int) {
		if node == nil || depth <= 0 {
			return
		}
		switch node.kind {
		case 'o':
			for i, key := range node.keys {
				item := node.vals[i]
				if item.kind == 'a' {
					if n := dupIDArrayLen(item, key); n > best {
						best = n
					}
				}
				walk(item, depth-1)
			}
		case 'a':
			for _, item := range node.arr {
				walk(item, depth-1)
			}
		case 's':
			// A string-encoded JSON payload carries the
			// same ids array as the plain body
			// (2026-12-29 third pass); the shared depth
			// budget bounds the nesting.
			if s, ok := node.scalar.(string); ok {
				trimmed := strings.TrimSpace(s)
				if len(trimmed) >= 2 && len(trimmed) <= maxBatchBodyScan &&
					(trimmed[0] == '{' || trimmed[0] == '[') {
					if inner, err := parseDupJSON(trimmed); err == nil {
						walk(inner, depth-1)
					}
				}
			}
		}
	}
	walk(root, 64)
	return best
}

// dupNode is a duplicate-preserving JSON tree: object
// keys keep every occurrence in document order.
type dupNode struct {
	kind   byte // 'o' object, 'a' array, 's' scalar
	keys   []string
	vals   []*dupNode
	arr    []*dupNode
	scalar any // string, json.Number, bool or nil
}

func parseDupJSON(body string) (*dupNode, error) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	root, err := parseDupValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("extra data after JSON value")
	}
	if tok, err := dec.Token(); err == nil {
		return nil, fmt.Errorf("extra data after JSON value: %v", tok)
	}
	return root, nil
}

func parseDupValue(dec *json.Decoder, depth int) (*dupNode, error) {
	if depth > 1000 {
		return nil, fmt.Errorf("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			node := &dupNode{kind: 'o'}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := keyTok.(string)
				val, err := parseDupValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				node.keys = append(node.keys, key)
				node.vals = append(node.vals, val)
			}
			_, err := dec.Token()
			return node, err
		case '[':
			node := &dupNode{kind: 'a'}
			for dec.More() {
				val, err := parseDupValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				node.arr = append(node.arr, val)
			}
			_, err := dec.Token()
			return node, err
		}
		return nil, fmt.Errorf("unexpected delimiter %v", t)
	default:
		return &dupNode{kind: 's', scalar: tok}, nil
	}
}

// dupIDArrayLen is idArrayLen over a duplicate-preserving
// array node: every element an ID-shaped scalar under an
// ids/*_ids key, or every element an object carrying an
// ID-shaped id/_id field (any duplicate occurrence).
func dupIDArrayLen(arr *dupNode, key string) int {
	if len(arr.arr) == 0 {
		return 0
	}
	if isIDsName(key) {
		scalars := true
		for _, item := range arr.arr {
			if item.kind != 's' {
				scalars = false
				break
			}
			if _, ok := idString(item.scalar); !ok {
				scalars = false
				break
			}
		}
		if scalars {
			return len(arr.arr)
		}
	}
	for _, item := range arr.arr {
		if item.kind != 'o' {
			return 0
		}
		carries := false
		for i, k := range item.keys {
			if k != "id" && k != "_id" {
				continue
			}
			if v := item.vals[i]; v.kind == 's' {
				if _, ok := idString(v.scalar); ok {
					carries = true
				}
			}
		}
		if !carries {
			return 0
		}
	}
	return len(arr.arr)
}

// idArrayLen counts the IDs in one JSON array: every element
// an ID-shaped scalar under an ids/*_ids key, or every element
// an object with an `id` field.
func idArrayLen(arr []any, key string) int {
	if len(arr) == 0 {
		return 0
	}
	if isIDsName(key) {
		scalars := true
		for _, item := range arr {
			if _, ok := idString(item); !ok {
				scalars = false
				break
			}
		}
		if scalars {
			return len(arr)
		}
		// An ids array of id-objects ({"ids":[{"id":1}]})
		// is the ids-property/id-objects shape the spec
		// half recognises; count it by the object rule
		// below instead of measuring it as zero.
	}
	count := 0
	for _, item := range arr {
		obj, ok := item.(*jsonx.Object)
		if !ok {
			return 0
		}
		// The id value itself must be ID-shaped: an
		// object carrying "id": null (or an object/array
		// id) is not an ID carrier. Mongo's _id counts.
		idValue, ok := obj.Values["id"]
		if !ok {
			idValue, ok = obj.Values["_id"]
		}
		if !ok {
			return 0
		}
		if _, ok := idString(idValue); !ok {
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
		if v == "" {
			return "", false // an empty string identifies nothing
		}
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

// declaredAuth derives one operation's declared-auth rank
// and first-alternative schemes from its own operation
// object (falling back to the spec's global requirement),
// mirroring specsecurity's classification: empty list is
// public, an empty alternative is optional, a readable
// first alternative is secured/global, anything malformed
// is undeclared. Deriving locally keeps concrete-ID and
// token-shaped path segments distinct — an inventory
// keyed by folded path merges /api/123/batch into
// /api/{id}/batch and can lend one route the other's
// auth — and keeps scheme names exact, so two distinct
// token-shaped schemes never compare as one redacted name.
func declaredAuth(details, spec map[string]any) (int, []string) {
	raw, present := details["security"]
	global := false
	if !present {
		raw, present = spec["security"]
		global = true
		if !present {
			return authRank("undeclared"), nil
		}
	}
	req, ok := raw.([]any)
	if !ok {
		return authRank("undeclared"), nil
	}
	if len(req) == 0 {
		if global {
			return authRank("undeclared"), nil
		}
		return authRank("public"), nil
	}
	for _, alternative := range req {
		if alt, ok := alternative.(map[string]any); ok && len(alt) == 0 {
			return authRank("optional"), firstAltSchemes(req)
		}
	}
	if schemes := firstAltSchemes(req); len(schemes) > 0 {
		if global {
			return authRank("global"), schemes
		}
		return authRank("secured"), schemes
	}
	return authRank("undeclared"), nil
}

// firstAltSchemes returns the valid scheme names of a
// requirement's first alternative, sorted.
func firstAltSchemes(req []any) []string {
	first, ok := req[0].(map[string]any)
	if !ok {
		return nil
	}
	names := []string{}
	for name, scopesRaw := range first {
		if strings.TrimSpace(name) == "" {
			continue
		}
		scopes, ok := scopesRaw.([]any)
		if !ok {
			continue
		}
		valid := true
		for _, scope := range scopes {
			if _, ok := scope.(string); !ok {
				valid = false
				break
			}
		}
		if valid {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// Analyze inventories the bulk operations declared in a parsed
// spec, in spec (path, method) order, with the auth comparison
// against each operation's single-item sibling and the
// per-item visibility from spec + recordings.
func Analyze(spec map[string]any, exchanges []models.Exchange) []BulkOp {
	operations := coverage.SpecOperations(spec)
	// Recordings half: match exchanges onto operations.
	type traffic struct {
		hits        int
		maxBatch    int
		observed207 bool
		saw2xx      bool
		saw4xx      bool
		sawItem4xx  bool
		successIDs  map[string]bool
		authRefused map[string]bool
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
			t = &traffic{successIDs: map[string]bool{},
				authRefused: map[string]bool{}}
			byOp[key] = t
		}
		identity := normalizeIdentityLabel(ex.IdentityLabel)
		t.hits++
		if n := batchSize(ex.RequestBody); n > t.maxBatch {
			t.maxBatch = n
		}
		if ex.Status == 207 {
			t.observed207 = true
		}
		if ex.Status >= 200 && ex.Status < 300 {
			t.saw2xx = true
			// An unlabeled exchange is an unknown
			// caller, not a distinct identity named
			// "": pooling it as one fabricated a
			// differing decision beside a named
			// refusal (2026-12-28).
			if identity != "" {
				t.successIDs[identity] = true
			}
		}
		if ex.Status >= 400 && ex.Status < 500 {
			t.saw4xx = true
			// A whole-request failure for the same
			// identity that also succeeded says nothing
			// about per-item decisions (2026-12-25):
			// 401/403 refuse the caller (an expired
			// token, then a login), 405 the method, 429
			// the rate. MixedStatuses stays the literal
			// record; visibility needs a per-item-shaped
			// failure, or an auth refusal of a different
			// identity than one that succeeded — that
			// does show an authorisation decision
			// differing by caller.
			switch ex.Status {
			case 401, 403:
				if identity != "" {
					t.authRefused[identity] = true
				}
			case 405, 429:
			default:
				t.sawItem4xx = true
			}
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
			Operation:   sanitizeOperation(op),
			Shape:       shape,
			ItemKind:    itemKind,
			Declared207: declares207(details),
		}
		itemMixed := false
		if t := byOp[op.Method+" "+op.Path]; t != nil {
			b.Hits = t.hits
			b.MaxBatch = t.maxBatch
			b.Observed207 = t.observed207
			b.MixedStatuses = t.saw2xx && t.saw4xx
			itemMixed = t.saw2xx && t.sawItem4xx
			if !itemMixed {
				for refused := range t.authRefused {
					for succeeded := range t.successIDs {
						if refused != succeeded {
							itemMixed = true
						}
					}
				}
			}
		}
		// Auth comparison against the single-item sibling.
		if sib := findSibling(operations, op, func(candidate models.Operation) int {
			rank, _ := declaredAuth(
				operationDetails(spec, candidate.Method, candidate.Path), spec)
			return rank
		}); sib != nil {
			sibCopy := sanitizeOperation(*sib)
			b.Sibling = &sibCopy
			bulkRank, bulkSchemes := declaredAuth(details, spec)
			sibDetails := operationDetails(spec, sib.Method, sib.Path)
			b.siblingAuthRank, b.siblingSchemes = declaredAuth(sibDetails, spec)
			// When both sides declare readable
			// requirements, compare the full
			// OR-of-AND alternatives (scopes
			// included): the rank/first-alternative
			// view misses a weaker extra
			// alternative and misorders optional
			// vs public. Undeclared/malformed
			// sides fall back on rank + coverage.
			bulkAlts, bulkOK := securityAlternatives(details, spec)
			sibAlts, sibOK := securityAlternatives(sibDetails, spec)
			switch {
			case bulkOK && sibOK:
				b.AuthVerdict = compareAlternatives(bulkAlts, sibAlts)
			case bulkRank < b.siblingAuthRank:
				b.AuthVerdict = AuthWeaker
			case bulkRank > b.siblingAuthRank:
				b.AuthVerdict = AuthStronger
			case !coversSchemes(bulkSchemes, b.siblingSchemes):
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
		case b.Declared207 || b.Observed207 || itemMixed:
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

// normalizeIdentityLabel folds disguised spellings of one
// identity together (first field wins): fullwidth, format
// characters, math/circled/small-cap letters and common
// homoglyphs. Without it a lookalike twin of a succeeding
// identity, refused, fabricated per-item visibility
// (2026-12-26 review).
func normalizeIdentityLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Mn, r) {
			if unicode.IsSpace(r) {
				return ' '
			}
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if folded, ok := identityHomoglyphs[r]; ok {
			return folded
		}
		return foldDisguisedRune(r)
	}, label)
	if fields := strings.Fields(cleaned); len(fields) > 0 {
		return strings.ToLower(fields[0])
	}
	return ""
}

var identityHomoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'х': 'x', 'у': 'y', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
}

// foldDisguisedRune folds math-alphanumeric, circled,
// parenthesised and small-cap letters to the Latin letter
// they imitate (2026-12-26 review; sibling precedent).
func foldDisguisedRune(r rune) rune {
	for _, start := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= start && r < start+52 {
			if off := r - start; off < 26 {
				return 'A' + off
			} else {
				return 'a' + off - 26
			}
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c
	}
	if folded, ok := smallCapLatin[r]; ok {
		return folded
	}
	return r
}

var smallCapLatin = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e',
	'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j',
	'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o',
	'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't',
	'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
}
