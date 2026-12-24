package gqllab

// Adversarial review of the 2026-12-24 gqllab wiring:
// RunProofs now judges every path through
// oracle.ConfirmTwiceGraphQL. Two failure directions
// are pinned here:
//
//  1. False INCONCLUSIVE: a body RunProofs actually
//     sends (viewer/search/connection with no object
//     ID, batch, alias, fragment, literal, directive,
//     delete/update replant) must be bindable, so a
//     true confirmation in vulnerable/partial mode is
//     not downgraded by the binding layer, and an
//     equivalent spelling of the same request (literal
//     vs variable ID, fragment vs expanded selection,
//     JSON key order, query root-field order) must
//     still bind.
//  2. Missed downgrade: a pair whose second run names
//     a different object (swapped alias IDs, reordered
//     nodes list, reversed batch, different search
//     term / page size / delete or update target) must
//     downgrade to INCONCLUSIVE, never stay reportable,
//     and an unbindable body must downgrade as unbound.
//
// Binding is only checked on a reportable pair, so a
// defended NOT_CONFIRMED pair must stay NOT_CONFIRMED
// even with swapped bodies (binding never upgrades).

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

const boundReviewEndpoint = "http://127.0.0.1:12345/graphql"

// boundReviewBodies reconstructs the exact request
// bodies RunProofs sends, path by path, using the same
// constructors, so a body that stopped binding would
// fail here even if RunProofs masked it.
func boundReviewBodies() map[string]string {
	url := boundReviewEndpoint
	bodies := map[string]string{
		"document":             exchange(url, qDocument, map[string]any{"id": GlobalID("1")}).RequestBody,
		"node":                 exchange(url, qNode, map[string]any{"id": GlobalID("1")}).RequestBody,
		"viewer.documents":     exchange(url, qViewer, nil).RequestBody,
		"nodes":                exchange(url, qNodes, map[string]any{"ids": []string{GlobalID("2"), GlobalID("1"), GlobalID("99")}}).RequestBody,
		"alias.node":           exchange(url, qAliasNode, map[string]any{"own": GlobalID("2"), "victim": GlobalID("1")}).RequestBody,
		"batch.node":           batchExchange(url).RequestBody,
		"document.fragment":    exchange(url, qFragment, map[string]any{"id": GlobalID("1")}).RequestBody,
		"document.literal":     exchange(url, qLiteral(GlobalID("1")), nil).RequestBody,
		"documents.connection": exchange(url, qConnection, map[string]any{"first": 10}).RequestBody,
		"alias.document":       exchange(url, qAliasDocument, map[string]any{"own": GlobalID("2"), "victim": GlobalID("1")}).RequestBody,
		"node.directive":       exchange(url, qDirectiveNode, map[string]any{"id": GlobalID("1")}).RequestBody,
		"batch.alias.node":     batchAliasExchange(url).RequestBody,
		"search.documents":     exchange(url, qSearch, map[string]any{"q": "private"}).RequestBody,
		"search.wildcard":      exchange(url, qSearch, map[string]any{"q": "%"}).RequestBody,
		"deleteDocument":       exchange(url, mDelete, map[string]any{"id": GlobalID("1")}).RequestBody,
		"updateDocument": exchange(url, mUpdate, map[string]any{"input": map[string]any{
			"id": GlobalID("1"), "ownerId": "bob", "body": "overwritten by bob"}}).RequestBody,
	}
	return bodies
}

// boundReviewSwapped is, per path, a second-run body
// naming a different object (or, for the no-ID paths, a
// different operation shape / argument), which must
// never reproduce the first run.
func boundReviewSwapped() map[string]string {
	url := boundReviewEndpoint
	batchSwapped, _ := json.Marshal([]map[string]any{
		{"query": qNode, "variables": map[string]any{"id": GlobalID("1")}},
		{"query": qNode, "variables": map[string]any{"id": GlobalID("2")}},
	})
	batchAliasSwapped, _ := json.Marshal([]map[string]any{
		{"query": `query { __schema { queryType { fields { name } } } }`},
		{"query": qAliasNode, "variables": map[string]any{
			"own": GlobalID("1"), "victim": GlobalID("2")}},
	})
	return map[string]string{
		"document":             exchange(url, qDocument, map[string]any{"id": GlobalID("2")}).RequestBody,
		"node":                 exchange(url, qNode, map[string]any{"id": GlobalID("2")}).RequestBody,
		"viewer.documents":     exchange(url, qSearch, map[string]any{"q": "private"}).RequestBody,
		"nodes":                exchange(url, qNodes, map[string]any{"ids": []string{GlobalID("1"), GlobalID("2"), GlobalID("99")}}).RequestBody,
		"alias.node":           exchange(url, qAliasNode, map[string]any{"own": GlobalID("1"), "victim": GlobalID("2")}).RequestBody,
		"batch.node":           string(batchSwapped),
		"document.fragment":    exchange(url, qFragment, map[string]any{"id": GlobalID("2")}).RequestBody,
		"document.literal":     exchange(url, qLiteral(GlobalID("2")), nil).RequestBody,
		"documents.connection": exchange(url, qConnection, map[string]any{"first": 1}).RequestBody,
		"alias.document":       exchange(url, qAliasDocument, map[string]any{"own": GlobalID("1"), "victim": GlobalID("2")}).RequestBody,
		"node.directive":       exchange(url, qDirectiveNode, map[string]any{"id": GlobalID("2")}).RequestBody,
		"batch.alias.node":     string(batchAliasSwapped),
		"search.documents":     exchange(url, qSearch, map[string]any{"q": "bob"}).RequestBody,
		"search.wildcard":      exchange(url, qSearch, map[string]any{"q": "private"}).RequestBody,
		"deleteDocument":       exchange(url, mDelete, map[string]any{"id": GlobalID("2")}).RequestBody,
		"updateDocument": exchange(url, mUpdate, map[string]any{"input": map[string]any{
			"id": GlobalID("2"), "ownerId": "bob", "body": "overwritten by bob"}}).RequestBody,
	}
}

var boundReviewPathOrder = []string{
	"document", "node", "viewer.documents", "nodes",
	"alias.node", "batch.node", "document.fragment",
	"document.literal", "documents.connection",
	"alias.document", "node.directive", "batch.alias.node",
	"search.documents", "search.wildcard",
	"deleteDocument", "updateDocument",
}

// TestBoundReviewPerPathVerdicts20261224 pins every
// path's verdict in all three modes through the real
// RunProofs (bound) wiring. A confirmed path must show
// the binding actually matched — not merely that the
// verdict survived — and no path in any mode may carry
// a binding-downgrade rule.
func TestBoundReviewPerPathVerdicts20261224(t *testing.T) {
	partialConfirmed := map[string]bool{
		"node": true, "alias.node": true, "batch.node": true,
		"node.directive": true, "batch.alias.node": true,
		"search.documents": true, "search.wildcard": true,
		"deleteDocument": true, "updateDocument": true,
	}
	for _, mode := range []Mode{Vulnerable, Defended, Partial} {
		rep, _ := runMode(t, mode)
		got := map[string]oracle.Decision{}
		for _, p := range rep.Paths {
			got[p.Path] = p.Decision
		}
		got["deleteDocument"] = rep.Delete.Decision
		got["updateDocument"] = rep.Update.Decision
		if len(rep.Paths) != 14 || len(got) != 16 {
			t.Fatalf("%s: %d read paths, %d total, want 14/16",
				mode, len(rep.Paths), len(got))
		}
		for _, path := range boundReviewPathOrder {
			d, ok := got[path]
			if !ok {
				t.Errorf("%s %s: missing from report", mode, path)
				continue
			}
			wantConfirmed := mode == Vulnerable ||
				(mode == Partial && partialConfirmed[path])
			if d.Rule == oracle.RuleGraphQLBindingMismatch ||
				d.Rule == oracle.RuleGraphQLBindingUnbound {
				t.Errorf("%s %s: binding downgrade leaked into RunProofs: %+v",
					mode, path, d)
			}
			if wantConfirmed {
				if d.Verdict != oracle.Confirmed || !d.Reportable ||
					d.Reproductions != 2 {
					t.Errorf("%s %s: %+v, want reportable CONFIRMED x2",
						mode, path, d)
				}
				if !strings.Contains(d.Reason, "GraphQL object binding matched") {
					t.Errorf("%s %s: confirmed without binding-match evidence: %q",
						mode, path, d.Reason)
				}
			} else {
				if d.Verdict != oracle.NotConfirmed || d.Reportable ||
					d.Reproductions != 0 {
					t.Errorf("%s %s: %+v, want NOT_CONFIRMED, not reportable",
						mode, path, d)
				}
			}
		}
		if rep.DeleteRuns != 2 || rep.UpdateRuns != 2 || !rep.CleanupOK {
			t.Errorf("%s: delete_runs=%d update_runs=%d cleanup=%v",
				mode, rep.DeleteRuns, rep.UpdateRuns, rep.CleanupOK)
		}
	}
}

// TestBoundReviewBodiesBindAndSwapsDowngrade20261224
// takes each path's real confirmed decision from a
// vulnerable run and re-pairs it: same body must stay
// reportable (no false INCONCLUSIVE), swapped-object
// body must downgrade to INCONCLUSIVE/mismatch.
func TestBoundReviewBodiesBindAndSwapsDowngrade20261224(t *testing.T) {
	rep, _ := runMode(t, Vulnerable)
	decisions := map[string]oracle.Decision{}
	for _, p := range rep.Paths {
		decisions[p.Path] = p.Decision
	}
	decisions["deleteDocument"] = rep.Delete.Decision
	decisions["updateDocument"] = rep.Update.Decision

	bodies, swapped := boundReviewBodies(), boundReviewSwapped()
	for _, path := range boundReviewPathOrder {
		d, body, other := decisions[path], bodies[path], swapped[path]
		if _, err := oracle.BindGraphQLRequest(boundReviewEndpoint, body); err != nil {
			t.Errorf("%s: RunProofs body is unbindable: %v", path, err)
			continue
		}
		same := oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: d, EndpointURL: boundReviewEndpoint, RequestBody: body},
			oracle.GraphQLBoundRun{Decision: d, EndpointURL: boundReviewEndpoint, RequestBody: body},
		).Decision
		if same.Verdict != oracle.Confirmed || !same.Reportable {
			t.Errorf("%s same body: %+v, want reportable CONFIRMED", path, same)
		}
		diff := oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: d, EndpointURL: boundReviewEndpoint, RequestBody: body},
			oracle.GraphQLBoundRun{Decision: d, EndpointURL: boundReviewEndpoint, RequestBody: other},
		).Decision
		if diff.Verdict != oracle.Inconclusive || diff.Reportable ||
			diff.Reproductions != 1 ||
			diff.Rule != oracle.RuleGraphQLBindingMismatch {
			t.Errorf("%s swapped body: %+v, want INCONCLUSIVE %s x1",
				path, diff, oracle.RuleGraphQLBindingMismatch)
		}
	}
}

// TestBoundReviewEquivalentSpellingsStillBind20261224
// pins the no-false-downgrade direction for spellings
// that name the same object/operation, plus the
// update second-identifier and directive-condition
// values binding as part of the request.
func TestBoundReviewEquivalentSpellingsStillBind20261224(t *testing.T) {
	rep, _ := runMode(t, Vulnerable)
	byPath := map[string]oracle.Decision{}
	for _, p := range rep.Paths {
		byPath[p.Path] = p.Decision
	}
	url := boundReviewEndpoint
	bodies := boundReviewBodies()

	stillBinds := []struct{ name, path, other string }{
		// Literal ID vs variable ID, same object.
		{"literal-vs-variable", "document.literal", bodies["document"]},
		// Fragment spread vs the equivalent inline
		// fragments (the equivalence the binder promises;
		// a flat selection set is a different template —
		// pinned as a mismatch below, conservative by
		// design and unreachable in RunProofs, which
		// sends the identical body twice).
		{"fragment-vs-inline", "document.fragment", exchange(url,
			`query($id: ID!) { document(id: $id) { ... on Document { id title body } ... on Document { owner } } }`,
			map[string]any{"id": GlobalID("1")}).RequestBody},
		// JSON key order / whitespace only.
		{"json-key-order", "node",
			`{ "variables" : {"id":"` + GlobalID("1") + `"} , "query" : ` +
				strconvQuote(qNode) + ` }`},
		// Query root-field order: aliases keep their IDs.
		{"alias-order", "alias.node", exchange(url,
			`query($own: ID!, $victim: ID!) { theirs: node(id: $victim) { id title body owner } mine: node(id: $own) { id title body owner } }`,
			map[string]any{"own": GlobalID("2"), "victim": GlobalID("1")}).RequestBody},
		// Directive default supplied explicitly.
		{"directive-default-explicit", "node.directive",
			exchange(url, qDirectiveNode,
				map[string]any{"id": GlobalID("1"), "show": true}).RequestBody},
	}
	for _, c := range stillBinds {
		d := byPath[c.path]
		out := oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: d, EndpointURL: url, RequestBody: bodies[c.path]},
			oracle.GraphQLBoundRun{Decision: d, EndpointURL: url, RequestBody: c.other},
		).Decision
		if out.Verdict != oracle.Confirmed || !out.Reportable {
			t.Errorf("%s: %+v, want reportable CONFIRMED (same object)", c.name, out)
		}
	}

	mustDiffer := []struct {
		name string
		d    oracle.Decision
		a, b string
	}{
		// Fragmented vs flat selection: same fields and
		// object, but the binder keeps the fragment
		// wrapper in the template, so pairing the two
		// spellings across runs downgrades. Conservative
		// (never a false CONFIRMED); RunProofs never
		// mixes spellings between its two runs.
		{"fragment-vs-flat", byPath["document.fragment"],
			bodies["document.fragment"], bodies["document"]},
		// Directive condition flipped: different execution.
		{"directive-condition-flipped", byPath["node.directive"],
			bodies["node.directive"],
			exchange(url, qDirectiveNode,
				map[string]any{"id": GlobalID("1"), "show": false}).RequestBody},
		// Update second identifier changed.
		{"update-ownerId", rep.Update.Decision, bodies["updateDocument"],
			exchange(url, mUpdate, map[string]any{"input": map[string]any{
				"id": GlobalID("1"), "ownerId": "alice", "body": "overwritten by bob"}}).RequestBody},
		// Update written body changed.
		{"update-body", rep.Update.Decision, bodies["updateDocument"],
			exchange(url, mUpdate, map[string]any{"input": map[string]any{
				"id": GlobalID("1"), "ownerId": "bob", "body": "other"}}).RequestBody},
		// No-ID paths still bind their shape: viewer
		// selection narrowed is a different operation.
		{"viewer-selection", byPath["viewer.documents"],
			bodies["viewer.documents"],
			exchange(url, `query { viewer { documents { id body } } }`, nil).RequestBody},
		// A batch of one is not a single envelope.
		{"batch-of-one-vs-single", byPath["node"], bodies["node"],
			`[{"query":` + strconvQuote(qNode) +
				`,"variables":{"id":"` + GlobalID("1") + `"}}]`},
	}
	for _, c := range mustDiffer {
		out := oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: c.d, EndpointURL: url, RequestBody: c.a},
			oracle.GraphQLBoundRun{Decision: c.d, EndpointURL: url, RequestBody: c.b},
		).Decision
		if out.Verdict != oracle.Inconclusive || out.Reportable ||
			out.Rule != oracle.RuleGraphQLBindingMismatch {
			t.Errorf("%s: %+v, want INCONCLUSIVE %s", c.name, out,
				oracle.RuleGraphQLBindingMismatch)
		}
	}
}

// TestBoundReviewUnboundAndDefendedPairs20261224:
// unbindable second bodies downgrade a confirmed pair
// as unbound (never silently pass), a different
// endpoint mismatches, and a defended pair is untouched
// by binding whatever bodies are supplied.
func TestBoundReviewUnboundAndDefendedPairs20261224(t *testing.T) {
	rep, _ := runMode(t, Vulnerable)
	var node oracle.Decision
	for _, p := range rep.Paths {
		if p.Path == "node" {
			node = p.Decision
		}
	}
	body := boundReviewBodies()["node"]
	unbound := map[string]string{
		"empty":          "",
		"persisted-only": `{"variables":{"id":"` + GlobalID("1") + `"},"extensions":{"persistedQuery":{"sha256Hash":"abc"}}}`,
		"duplicate-keys": `{"query":` + strconvQuote(qNode) + `,"query":` + strconvQuote(qNode) + `,"variables":{"id":"` + GlobalID("1") + `"}}`,
		"malformed":      `{"query":`,
	}
	for name, other := range unbound {
		out := oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: node, EndpointURL: boundReviewEndpoint, RequestBody: body},
			oracle.GraphQLBoundRun{Decision: node, EndpointURL: boundReviewEndpoint, RequestBody: other},
		).Decision
		if out.Verdict != oracle.Inconclusive || out.Reportable ||
			out.Rule != oracle.RuleGraphQLBindingUnbound {
			t.Errorf("%s: %+v, want INCONCLUSIVE %s", name, out,
				oracle.RuleGraphQLBindingUnbound)
		}
	}
	// Different endpoint (port) with the identical body.
	out := oracle.ConfirmTwiceGraphQL(
		oracle.GraphQLBoundRun{Decision: node, EndpointURL: boundReviewEndpoint, RequestBody: body},
		oracle.GraphQLBoundRun{Decision: node, EndpointURL: "http://127.0.0.1:9999/graphql", RequestBody: body},
	).Decision
	if out.Verdict != oracle.Inconclusive || out.Reportable ||
		out.Rule != oracle.RuleGraphQLBindingMismatch {
		t.Errorf("endpoint swap: %+v, want INCONCLUSIVE %s", out,
			oracle.RuleGraphQLBindingMismatch)
	}

	defended, _ := runMode(t, Defended)
	for _, p := range defended.Paths {
		out := oracle.ConfirmTwiceGraphQL(
			oracle.GraphQLBoundRun{Decision: p.Decision, EndpointURL: boundReviewEndpoint, RequestBody: body},
			oracle.GraphQLBoundRun{Decision: p.Decision, EndpointURL: boundReviewEndpoint, RequestBody: ""},
		).Decision
		if out.Verdict != oracle.NotConfirmed || out.Reportable {
			t.Errorf("defended %s with unbound body: %+v, want NOT_CONFIRMED untouched",
				p.Path, out)
		}
	}
}

func strconvQuote(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}
