// Package depgraph is the resource dependency graph from an
// OpenAPI spec (the apiguard axis) (Go port).
//
// apiguard-cli builds a directed acyclic graph of producers ->
// consumers from the spec (POST /projects creates {id} -> GET
// /projects/{id}/export consumes it) and propagates ownership
// along the edges, reaching nested routes where isolated scanners
// score 0%. Our coverage knows the operation inventory but not
// the edges — so this module infers them, deterministically and
// offline, from the spec alone.
//
// Rules (both must hold for an edge):
//
// 1. Producer: an operation whose 2xx response schema (201
// Created included — the canonical create answer) declares at
// least one id-like field at the object root, in list items, or
// under a data/result envelope — a field whose normalised name
// is `id`/`uuid`/`guid` or ends in `id`/`uuid` (order_id,
// postId, vehicleId, postUuid), never a word that merely ends in
// the letters "id" (valid, paid, grid) and never a nested
// relation's id (author.id is the author's, not the object's).
// A GET
// list operation counts too: its items are identifiers the caller
// can then consume (GET /vehicles -> GET /vehicle/{vehicleId}/
// location).
// 2. Consumer: an operation whose path template has a `{param}`
// segment, and the producer's path starts (segment-wise) with the
// consumer's path up to its first parameter — the shared
// collection prefix (POST /community/posts and GET
// /community/posts/{postId} share /community/posts; a parameter
// may sit inside a segment, {postId}.json). The parameter must
// match the producer's id field: same normalised name, an
// id-like parameter against a bare `id`/`uuid`/`guid` field, or
// a bare `{id}`/`{uuid}` parameter against any id-like field.
//
// Unresolved consumers are the parameterised operations no
// producer feeds — the places the replay engine (Week 3) cannot
// drive identifiers from the spec alone and must learn them from
// recorded traffic instead. Nothing here does network I/O.
//
// Mirrors b0la_hunt3r/depgraph.py.
package depgraph

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/exposure"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var paramRe = regexp.MustCompile(`\{([^{}]+)\}`)

// normalise lowercases a name and drops `_`/`-`: `vehicleId` ->
// `vehicleid`, `order_id` -> `orderid`, `uuid` -> `uuid`.
func normalise(name string) string {
	// Padding around a spec name ("{ noteId }", " noteId ")
	// is the same name, not a different one (wave 38).
	name = strings.TrimSpace(name)
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "_", ""), "-", "")
}

// nonIDWords end in the letters "id" without naming an
// identifier; they must not manufacture producers.
var nonIDWords = map[string]bool{
	"valid": true, "invalid": true, "paid": true, "prepaid": true,
	"overpaid": true, "grid": true, "android": true, "hybrid": true,
	"rapid": true, "fluid": true, "liquid": true, "solid": true,
	"candid": true, "florid": true, "placid": true, "limpid": true,
	"turbid": true, "morbid": true, "sordid": true,
	// Wave 38: plausible field names ending in "id" that
	// name no identifier — a bare {id} consumer must not
	// be fed by a covid/stupid/pyramid field.
	"covid": true, "stupid": true, "pyramid": true,
	"plasmid": true, "orchid": true, "squalid": true,
	"intrepid": true, "lipid": true,
}

// isIDLike reports whether a field or parameter name is id-like:
// its normalised name is `id`, `uuid` or `guid`, or ends in `id`
// or `uuid` (userid, postUuid) — minus the nonIDWords.
func isIDLike(fieldName string) bool {
	normalised := normalise(fieldName)
	if nonIDWords[normalised] {
		return false
	}
	return normalised == "id" || normalised == "uuid" || normalised == "guid" ||
		strings.HasSuffix(normalised, "id") || strings.HasSuffix(normalised, "uuid")
}

// segmentParams returns the `{param}` names embedded in one path
// segment (a whole-segment parameter, or {postId}.json / file-{id}).
func segmentParams(segment string) []string {
	out := []string{}
	for _, match := range paramRe.FindAllStringSubmatch(segment, -1) {
		out = append(out, match[1])
	}
	return out
}

func segments(path string) []string {
	out := []string{}
	for _, segment := range strings.Split(path, "/") {
		if segment != "" {
			out = append(out, segment)
		}
	}
	return out
}

// consumerPrefix returns the path segments before the first
// `{param}` of a parameterised operation, or nil when it has no
// parameter.
func consumerPrefix(operation models.Operation) []string {
	segs := segments(operation.Path)
	for i, segment := range segs {
		if len(segmentParams(segment)) > 0 {
			return segs[:i]
		}
	}
	return nil
}

// paramMatches reports whether a path parameter is fed by an id
// field: same normalised name, or a `*id` parameter against an
// `id`/`uuid` field.
func paramMatches(param, idField string) bool {
	paramNorm := normalise(param)
	fieldNorm := normalise(idField)
	if paramNorm == fieldNorm {
		return isIDLike(param)
	}
	bare := func(norm string) bool {
		return norm == "id" || norm == "uuid" || norm == "guid"
	}
	// {postId} is fed by a bare id field; a bare {id}/{uuid} is
	// fed by any id-like field (postId, docUuid).
	return (isIDLike(param) && bare(fieldNorm)) ||
		(bare(paramNorm) && isIDLike(idField))
}

// envelopeSegments are response wrapper names whose contents
// are the produced object itself ({"data": {"id": …}}), unlike a
// nested relation ({"author": {"id": …}}).
var envelopeSegments = map[string]bool{
	"data": true, "result": true, "results": true, "item": true,
	"items": true, "record": true, "records": true, "resource": true,
	"payload": true,
}

// producerPathOK reports whether a declared field's containing
// path is the produced object: the root, list items, or one
// envelope segment (optionally a list under it).
func producerPathOK(path string) bool {
	if path == "" || path == "[*]" {
		return true
	}
	// An envelope chain (data.items[*].id, result.data.id)
	// is still the produced object; any non-envelope
	// segment (data.author.id) is a nested relation.
	for _, segment := range strings.Split(path, ".") {
		name := strings.TrimSuffix(segment, "[*]")
		if !envelopeSegments[strings.ToLower(name)] {
			return false
		}
	}
	return true
}

// ProducerIDFields returns the id-like field names an operation's
// 2xx responses declare at the produced object's root (leaf
// names only — `posts[*].id` and `data.id` count as `id`; a
// nested relation's `author.id` does not). Every declared 2xx
// status is read, so a 201-only create is a producer.
func ProducerIDFields(spec map[string]any, operation models.Operation) map[string]bool {
	components := map[string]any{}
	if comps, ok := spec["components"].(map[string]any); ok {
		if schemas, ok := comps["schemas"].(map[string]any); ok {
			components = schemas
		}
	}
	fields := make(map[string]bool)
	collect := func(schema map[string]any) {
		for pair := range exposure.DeclaredFieldPairs(schema, components) {
			if producerPathOK(pair.Path) && isIDLike(pair.Name) {
				fields[pair.Name] = true
			}
		}
	}
	for _, status := range declared2xxStatuses(spec, operation) {
		if schema := exposure.ResponseSchema(spec, operation, status); schema != nil {
			collect(schema)
		}
	}
	// Wave 38 fallback: spec spellings the strict lookup
	// drops — a "2XX" response key (valid OpenAPI), a
	// padded status key, a vendor +json media type, a
	// charset parameter — still declare the schema.
	for _, schema := range fallbackResponseSchemas(spec, operation) {
		collect(schema)
	}
	return fields
}

// operationDetails finds an operation's spec node, tolerating
// method case/padding on direct calls.
func operationDetails(spec map[string]any, operation models.Operation) map[string]any {
	paths, _ := spec["paths"].(map[string]any)
	item, _ := paths[operation.Path].(map[string]any)
	want := strings.ToLower(strings.TrimSpace(operation.Method))
	for key, value := range item {
		if strings.ToLower(strings.TrimSpace(key)) == want {
			details, _ := value.(map[string]any)
			return details
		}
	}
	return nil
}

// fallbackResponseSchemas returns 2xx response schemas under
// spellings exposure.ResponseSchema does not read. The
// "default" response is used only when no 2xx key exists at
// all, so a default error shape never manufactures a
// producer beside a real 2xx schema.
func fallbackResponseSchemas(spec map[string]any, operation models.Operation) []map[string]any {
	details := operationDetails(spec, operation)
	responses, _ := details["responses"].(map[string]any)
	keys := make([]string, 0, len(responses))
	for key := range responses {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var schemas []map[string]any
	has2xx := false
	for _, key := range keys {
		trimmed := strings.TrimSpace(key)
		code, err := strconv.Atoi(trimmed)
		is2xx := strings.EqualFold(trimmed, "2xx") ||
			(err == nil && code >= 200 && code < 300)
		if !is2xx {
			continue
		}
		has2xx = true
		if schema := jsonContentSchema(responses[key]); schema != nil {
			schemas = append(schemas, schema)
		}
	}
	if !has2xx {
		for _, key := range keys {
			if strings.EqualFold(strings.TrimSpace(key), "default") {
				if schema := jsonContentSchema(responses[key]); schema != nil {
					schemas = append(schemas, schema)
				}
			}
		}
	}
	return schemas
}

// jsonContentSchema picks the JSON schema from a response
// node: application/json first, then any +json vendor type,
// ignoring case and media parameters, deterministically.
func jsonContentSchema(response any) map[string]any {
	entry, _ := response.(map[string]any)
	content, _ := entry["content"].(map[string]any)
	keys := make([]string, 0, len(content))
	for key := range content {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var fallback map[string]any
	for _, key := range keys {
		media := strings.ToLower(strings.TrimSpace(strings.Split(key, ";")[0]))
		if media != "application/json" && !strings.HasSuffix(media, "+json") {
			continue
		}
		mediaMap, _ := content[key].(map[string]any)
		schema, _ := mediaMap["schema"].(map[string]any)
		if schema == nil {
			continue
		}
		if media == "application/json" {
			return schema
		}
		if fallback == nil {
			fallback = schema
		}
	}
	return fallback
}

// declared2xxStatuses lists the numeric 2xx response statuses an
// operation declares, sorted; with none declared it falls back
// to 200 so the "2xx"/"default" schema lookup still runs.
func declared2xxStatuses(spec map[string]any, operation models.Operation) []int {
	details := operationDetails(spec, operation)
	responses, _ := details["responses"].(map[string]any)
	statuses := []int{}
	for key := range responses {
		if code, err := strconv.Atoi(strings.TrimSpace(key)); err == nil && code >= 200 && code < 300 {
			statuses = append(statuses, code)
		}
	}
	if len(statuses) == 0 {
		return []int{200}
	}
	sort.Ints(statuses)
	return statuses
}

// DependencyGraph is the inferred producer -> consumer edges of a
// spec, and the parameterised operations no producer feeds.
type DependencyGraph struct {
	Edges      []models.DependencyEdge
	Unresolved []models.Operation
}

// BuildDependencyGraph returns the producer -> consumer edges of
// a spec, plus the parameterised operations no producer feeds.
func BuildDependencyGraph(spec map[string]any) DependencyGraph {
	operations := coverage.SpecOperations(spec)
	type producer struct {
		operation models.Operation
		fields    map[string]bool
	}
	// Index producers by every segment prefix of their path, so a
	// consumer looks up its collection prefix directly instead of
	// scanning every producer (quadratic on a huge spec).
	byPrefix := map[string][]producer{}
	for _, operation := range operations {
		fields := ProducerIDFields(spec, operation)
		if len(fields) == 0 {
			continue
		}
		p := producer{operation, fields}
		segs := segments(operation.Path)
		for i := 0; i <= len(segs); i++ {
			key := strings.Join(segs[:i], "/")
			byPrefix[key] = append(byPrefix[key], p)
		}
	}

	edges := []models.DependencyEdge{}
	unresolved := []models.Operation{}
	for _, consumer := range operations {
		prefix := consumerPrefix(consumer)
		if prefix == nil {
			continue
		}
		params := []string{}
		for _, segment := range segments(consumer.Path) {
			params = append(params, segmentParams(segment)...)
		}
		var found []models.DependencyEdge
		for _, p := range byPrefix[strings.Join(prefix, "/")] {
			if p.operation == consumer {
				continue
			}
			for _, param := range params {
				matches := []string{}
				for field := range p.fields {
					if paramMatches(param, field) {
						matches = append(matches, field)
					}
				}
				if len(matches) > 0 {
					sort.Strings(matches)
					found = append(found, models.DependencyEdge{
						Producer: p.operation,
						Consumer: consumer,
						Via:      strings.Join(prefix, "/"),
						IDField:  matches[0],
					})
					break
				}
			}
		}
		if len(found) > 0 {
			edges = append(edges, found...)
		} else {
			unresolved = append(unresolved, consumer)
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Consumer.Path != edges[j].Consumer.Path {
			return edges[i].Consumer.Path < edges[j].Consumer.Path
		}
		if edges[i].Consumer.Method != edges[j].Consumer.Method {
			return edges[i].Consumer.Method < edges[j].Consumer.Method
		}
		if edges[i].Producer.Path != edges[j].Producer.Path {
			return edges[i].Producer.Path < edges[j].Producer.Path
		}
		return edges[i].Producer.Method < edges[j].Producer.Method
	})
	return DependencyGraph{Edges: edges, Unresolved: unresolved}
}
