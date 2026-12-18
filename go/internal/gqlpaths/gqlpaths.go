// Package gqlpaths turns the GraphQL inventory
// (internal/graphql) into a multi-path probe plan: in
// GraphQL one object is reachable many ways — direct
// field invoice(id:), Relay node(id:)/nodes(ids:),
// nested under me{...}, search unions, and mutation
// payloads — and the ownership check often lives on
// one path, not on the object. Testing only the path
// the UI uses is how the gap survives.
//
// This package is pure and offline: it reads inventory
// entries, never sends traffic, and never copies ID
// values. Every probe carries its safety class
// (read-only vs state-changing) and the deterministic
// proof it would need — a served response is a signal,
// the oracle (canary marker / owner state change,
// reproduced twice) is the finding. Mutations are
// planned, never executed here; executing one needs
// the stateverify contract (--allow-writes, canary
// object only).
package gqlpaths

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

// Probe kinds.
const (
	KindNode       = "node_refetch"
	KindDirect     = "direct_field"
	KindMutation   = "mutation"
	KindDeleteLike = "delete_mutation"
	KindIntrospect = "introspection"
)

// Probe is one planned cross-identity test of one path
// to an object.
type Probe struct {
	Kind          string
	Operation     string // query | mutation
	RootField     string
	Endpoint      string
	IDVariables   []string
	GlobalIDTypes []string
	// Priority: lower runs first. Delete-like mutations
	// and node refetch outrank direct fields because
	// they are the paths incremental development
	// forgets to authorise.
	Priority int
	// StateChanging probes need --allow-writes and a
	// canary object; read probes need only the two
	// provisioned identities.
	StateChanging bool
	// Proof is the deterministic confirmation this path
	// requires before anything is reportable.
	Proof string
	// Signal is the inventory verdict that put this
	// path on the plan.
	Signal string
}

var deleteLikeRe = regexp.MustCompile(`(?i)^(delete|remove|destroy|trash|purge|archive)[A-Z_]|(?i)(delete|remove|destroy)$`)

// Plan builds the probe list from inventory entries.
// Refused-only and inconclusive-only paths stay on the
// plan at the lowest priority: a refusal recorded for
// the owner's own ID says nothing about another
// identity's ID, which is exactly the untested case.
func Plan(entries []graphql.Entry) []Probe {
	var probes []Probe
	seen := map[string]bool{}
	for _, e := range entries {
		key := e.Operation + "\x00" + e.RootField + "\x00" + e.Endpoint
		if seen[key] || e.RootField == "" {
			continue
		}
		seen[key] = true
		p := Probe{
			Operation:     e.Operation,
			RootField:     e.RootField,
			Endpoint:      e.Endpoint,
			IDVariables:   append([]string(nil), e.IDVariables...),
			GlobalIDTypes: append([]string(nil), e.GlobalIDTypes...),
			Signal:        e.Verdict,
		}
		switch {
		case e.Introspection || e.RootField == "__schema" || e.RootField == "__type":
			p.Kind, p.Priority = KindIntrospect, 90
			p.Proof = "schema data served to a non-admin identity (disclosure signal; gate introspection, not an object finding)"
		case e.Operation == "mutation" && deleteLikeRe.MatchString(e.RootField):
			p.Kind, p.Priority, p.StateChanging = KindDeleteLike, 10, true
			p.Proof = "owner post-state shows the canary object gone/soft-deleted after the other identity's mutation, reproduced on a fresh canary (stateverify); a 200/data payload alone proves nothing"
		case e.Operation != "mutation" && (e.NodeField || e.RootField == "node" || e.RootField == "nodes"):
			p.Kind, p.Priority = KindNode, 20
			p.Proof = "owner's canary marker in the other identity's node response, absent from that identity's baseline, reproduced twice"
		case e.Operation == "mutation":
			p.Kind, p.Priority, p.StateChanging = KindMutation, 40, true
			p.Proof = "owner pre/post state change under the other identity's mutation (stateverify), reproduced twice; mutation payload echo is not proof"
		case deleteLikeRe.MatchString(e.RootField):
			// Delete-named query: bad-but-real APIs mutate
			// on GET/query. Treat as state-changing, never
			// render into the aliased read query.
			p.Kind, p.Priority, p.StateChanging = KindDeleteLike, 15, true
			p.Proof = "owner post-state shows the canary object gone/soft-deleted after the other identity's delete-named query, reproduced on a fresh canary (stateverify)"
		default:
			p.Kind, p.Priority = KindDirect, 30
			p.Proof = "owner's canary marker (or private value) in the other identity's response, absent from baseline, reproduced twice"
		}
		// Cross-served signals jump the queue within
		// their kind: the recording already shows the
		// same ID reaching two identities.
		if e.Verdict == graphql.VerdictCrossIDServed ||
			e.Verdict == graphql.VerdictGlobalIDCrossServed {
			p.Priority -= 5
		}
		if e.Verdict == graphql.VerdictRefusedOnly {
			p.Priority += 50
		}
		probes = append(probes, p)
	}
	sort.SliceStable(probes, func(i, j int) bool {
		if probes[i].Priority != probes[j].Priority {
			return probes[i].Priority < probes[j].Priority
		}
		if probes[i].RootField != probes[j].RootField {
			return probes[i].RootField < probes[j].RootField
		}
		return probes[i].Endpoint < probes[j].Endpoint
	})
	return probes
}

var fieldNameRe = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)

// AliasedReadQuery renders one read-only aliased query
// asking for the owner's object through every planned
// read path at once, as the other identity. Aliases
// keep each path's answer attributable: data.<alias>
// null vs object is the per-path verdict input, and a
// partial-data response (one path null, another
// served) is exactly the inconsistent-check shape.
//
// Only node/direct probes with a known ID variable are
// rendered; mutations are never rendered into a query.
// The variable is a placeholder ($id) — the operator
// supplies the canary object's ID/global ID; no ID
// value is ever baked in here. Field names are
// validated, never interpolated raw.
func AliasedReadQuery(probes []Probe) (string, []string, error) {
	return AliasedReadQueryFields(probes, []string{"id"})
}

// AliasedReadQueryFields is AliasedReadQuery with an
// operator-chosen selection set: { id } alone can never
// carry the canary marker, so the operator names the
// marker-bearing field(s) their schema exposes (e.g.
// body, title). Field names are validated, never
// interpolated raw.
func AliasedReadQueryFields(probes []Probe, fields []string) (string, []string, error) {
	if len(fields) == 0 {
		fields = []string{"id"}
	}
	for _, f := range fields {
		if !fieldNameRe.MatchString(f) {
			return "", nil, fmt.Errorf("gqlpaths: invalid selection field %q", f)
		}
	}
	selection := "{ " + strings.Join(fields, " ") + " }"
	var lines, skipped []string
	usedAlias := map[string]bool{}
	for _, p := range probes {
		if p.StateChanging || (p.Kind != KindNode && p.Kind != KindDirect) {
			skipped = append(skipped, p.RootField+" ("+p.Kind+")")
			continue
		}
		if !fieldNameRe.MatchString(p.RootField) || len(p.IDVariables) == 0 ||
			!fieldNameRe.MatchString(p.IDVariables[0]) {
			skipped = append(skipped, p.RootField+" (unrenderable field/variable)")
			continue
		}
		alias := "p_" + p.RootField
		for n := 2; usedAlias[alias]; n++ {
			alias = fmt.Sprintf("p_%s_%d", p.RootField, n)
		}
		usedAlias[alias] = true
		arg := p.IDVariables[0]
		if p.RootField == "nodes" {
			lines = append(lines, fmt.Sprintf("  %s: %s(%s: [$id]) %s", alias, p.RootField, arg, selection))
		} else {
			lines = append(lines, fmt.Sprintf("  %s: %s(%s: $id) %s", alias, p.RootField, arg, selection))
		}
	}
	if len(lines) == 0 {
		return "", skipped, fmt.Errorf("gqlpaths: no renderable read paths in plan")
	}
	q := "query B0laMultiPath($id: ID!) {\n" + strings.Join(lines, "\n") + "\n}"
	return q, skipped, nil
}

// Coverage reports which planned paths have no recorded
// cross-identity test yet. tested holds "operation
// rootField" keys the operator has actually probed.
// A plan where the direct field was tested but node
// was not is the partial-fix gap, named explicitly.
type Coverage struct {
	Planned  int
	Tested   int
	Untested []Probe
	// PartialFixRisk: at least one path tested and at
	// least one read path to the same surface untested.
	PartialFixRisk bool
}

func CoverageOf(probes []Probe, tested map[string]bool) Coverage {
	c := Coverage{Planned: len(probes)}
	for _, p := range probes {
		if tested[p.Operation+" "+p.RootField+" "+p.Endpoint] || tested[p.Operation+" "+p.RootField] && p.Endpoint == "" {
			c.Tested++
		} else {
			c.Untested = append(c.Untested, p)
		}
	}
	c.PartialFixRisk = c.Tested > 0 && len(c.Untested) > 0
	return c
}

// Summary is the one-line plan digest for CLI/report.
func Summary(probes []Probe) string {
	byKind := map[string]int{}
	stateChanging := 0
	for _, p := range probes {
		byKind[p.Kind]++
		if p.StateChanging {
			stateChanging++
		}
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%s=%d", k, byKind[k]))
	}
	return fmt.Sprintf("%d path(s) [%s], %d state-changing (canary + --allow-writes only)",
		len(probes), strings.Join(parts, " "), stateChanging)
}

// FilterType narrows a plan to paths plausibly reaching
// one object type: node refetch (any type), paths whose
// recorded global IDs decode to the type, and direct/
// mutation fields naming the type. Introspection is
// dropped — it reaches schema, not the object. An
// empty type returns the plan unchanged.
func FilterType(probes []Probe, typeName string) []Probe {
	typeName = strings.TrimSpace(typeName)
	if typeName == "" {
		return probes
	}
	var out []Probe
	for _, p := range probes {
		if p.Kind == KindNode {
			out = append(out, p)
			continue
		}
		match := fieldNamesType(p.RootField, typeName)
		for _, t := range p.GlobalIDTypes {
			if strings.EqualFold(t, typeName) {
				match = true
			}
		}
		if match && p.Kind != KindIntrospect {
			out = append(out, p)
		}
	}
	return out
}

// fieldNamesType: camelCase/snake segment match, so
// FilterType("User") does not keep abuserReport.
func fieldNamesType(field, typeName string) bool {
	segments := []string{}
	cur := ""
	for _, r := range field {
		if r == '_' || r == '-' {
			if cur != "" {
				segments = append(segments, cur)
				cur = ""
			}
			continue
		}
		if r >= 'A' && r <= 'Z' && cur != "" {
			segments = append(segments, cur)
			cur = string(r)
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		segments = append(segments, cur)
	}
	for _, seg := range segments {
		if strings.EqualFold(seg, typeName) ||
			strings.EqualFold(seg, typeName+"s") {
			return true
		}
	}
	return false
}
