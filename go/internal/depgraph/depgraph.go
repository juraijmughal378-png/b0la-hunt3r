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
// 1. Producer: an operation whose 2xx response schema declares at
// least one id-like field — a field whose normalised name is `id`
// or `uuid`, or ends in `id` (order_id, postId, vehicleId). A GET
// list operation counts too: its items are identifiers the caller
// can then consume (GET /vehicles -> GET /vehicle/{vehicleId}/
// location).
// 2. Consumer: an operation whose path template has a `{param}`
// segment, and the producer's path starts (segment-wise) with the
// consumer's path up to its first parameter — the shared
// collection prefix (POST /community/posts and GET
// /community/posts/{postId} share /community/posts). The
// parameter must match the producer's id field: same normalised
// name, or a `*id` parameter against an `id`/`uuid` field.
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
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/exposure"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var paramRe = regexp.MustCompile(`^\{[^/{}]+\}$`)

// normalise lowercases a name and drops `_`/`-`: `vehicleId` ->
// `vehicleid`, `order_id` -> `orderid`, `uuid` -> `uuid`.
func normalise(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(name), "_", ""), "-", "")
}

// isIDLike reports whether a field name is id-like: its
// normalised name is `id` or `uuid`, or ends in `id`.
func isIDLike(fieldName string) bool {
	normalised := normalise(fieldName)
	return normalised == "id" || normalised == "uuid" || strings.HasSuffix(normalised, "id")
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
		if paramRe.MatchString(segment) {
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
		return true
	}
	return strings.HasSuffix(paramNorm, "id") && (fieldNorm == "id" || fieldNorm == "uuid")
}

// ProducerIDFields returns the id-like field names an operation's
// 2xx response declares (leaf names only — `posts[*].id` counts
// as `id`).
func ProducerIDFields(spec map[string]any, operation models.Operation) map[string]bool {
	components := map[string]any{}
	if comps, ok := spec["components"].(map[string]any); ok {
		if schemas, ok := comps["schemas"].(map[string]any); ok {
			components = schemas
		}
	}
	schema := exposure.ResponseSchema(spec, operation, 200)
	if schema == nil {
		return map[string]bool{}
	}
	pairs := exposure.DeclaredFieldPairs(schema, components)
	fields := make(map[string]bool)
	for pair := range pairs {
		if isIDLike(pair.Name) {
			fields[pair.Name] = true
		}
	}
	return fields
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
	producers := []producer{}
	for _, operation := range operations {
		fields := ProducerIDFields(spec, operation)
		if len(fields) > 0 {
			producers = append(producers, producer{operation, fields})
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
			if paramRe.MatchString(segment) {
				params = append(params, segment[1:len(segment)-1])
			}
		}
		var found []models.DependencyEdge
		for _, p := range producers {
			if p.operation == consumer {
				continue
			}
			producerSegments := segments(p.operation.Path)
			if len(producerSegments) < len(prefix) {
				continue
			}
			match := true
			for i, seg := range prefix {
				if producerSegments[i] != seg {
					match = false
					break
				}
			}
			if !match {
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
		return edges[i].Producer.Path < edges[j].Producer.Path
	})
	return DependencyGraph{Edges: edges, Unresolved: unresolved}
}
