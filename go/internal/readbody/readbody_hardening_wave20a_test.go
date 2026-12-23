package readbody

import "testing"

// Wave 20A (2026-12-22): action-array central gate —
// the wave 7A residual. planlint and replayplan each
// closed {"action":["delete"]} with a local
// queryBodyDestructiveAction, but the shared readbody
// gate only judged a carrier value when it was a bare
// string; an array/object value recursed without the
// carrier context, so callers trusting the central
// gate alone (replay engine, matrix runner, stateverify)
// approved the batch shape. Every unsafe shape below
// was probed against the pre-fix gate and approved.
func TestWave20AActionArrayObjectRefused(t *testing.T) {
	for _, body := range []string{
		// The wave 7A shapes, now at the central gate.
		`{"action":["delete"]}`,
		`{"action":{"name":"delete"}}`,
		`{"filter":{"action":["share"]}}`,
		// Batch / nested spellings of the same carrier.
		`{"action":["search","delete"]}`,
		`{"action":[[["delete"]]]}`,
		`{"action":[{"label":"delete"}]}`,
		`{"action":{"run":1}}`,
		`[{"action":["delete"]}]`,
		`{"filter":{"action":["delete"]}}`,
		// Tokenised and plural carriers carry the
		// context into the array too.
		`{"actionType":["delete"]}`,
		`{"actions":["delete"]}`,
		`{"operations":["transfer"]}`,
		`{"op":["add"],"path":"/title"}`,
		`{"type":["delete"]}`,
		`{"kind":{"name":"purge"}}`,
		// Separator / encoded spellings inside the
		// array refuse exactly as they do bare.
		`{"action":["delete/note"]}`,
		`{"action":["%64elete"]}`,
		`{"action":["deleteNote"]}`,
		// A nested query key in array/object shape
		// smuggles the same GraphQL document the bare
		// string shape already refused.
		`{"filter":{"query":["mutation { deleteNote }"]}}`,
		`{"filter":{"query":{"doc":"mutation { deleteNote }"}}}`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = true, want false", body)
		}
	}
}

// Wave 20A (safe lookalikes stay): a carrier array or
// object naming only read actions is an ordinary
// filter, a non-carrier field may list destructive
// words as data, and nested search text in an array
// stays search text.
func TestWave20AActionArrayLookalikesKept(t *testing.T) {
	for _, body := range []string{
		`{"action":["search","export"]}`,
		`{"actions":["search","preview"]}`,
		`{"action":{"name":"search"}}`,
		`{"action":[123,true,null]}`,
		`{"action":[]}`,
		`{"tags":["delete","search"]}`,
		`{"documentType":"post","action":["search"]}`,
		`{"filter":{"query":["mutation notes","delete explained"]}}`,
		// GraphQL variables are query arguments, not a
		// QUERY filter carrier (wave 7A pin).
		`{"query":"query { node { id } }","variables":{"action":["delete"]}}`,
	} {
		if !IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = false, want true", body)
		}
	}
}
