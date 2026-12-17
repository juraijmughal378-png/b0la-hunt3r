package globalid

import (
	"strings"
	"testing"
)

// Hardening wave 38: non-executable query text (string literal
// contents), case-variant envelope keys, malformed batch
// entries, and shared/cyclic variable structures.

const wave38User42 = "VXNlcjo0Mg==" // User:42

// A node(id:) shape inside a string literal is data, not a
// field: it must not inventory, while the real field beside it
// still does. Same for a variable-default shape in a string.
func TestWave38StringLiteralContentsAreNotFields(t *testing.T) {
	q := `{ search(q: "node(id: 123) and $x: ID = \"` + wave38User42 + `\"") user(userId: 7) { id } }`
	refs := ScanQuery(q)
	for _, r := range refs {
		if r.Field == "node" || r.Variable == "x" {
			t.Fatalf("string contents inventoried: %+v (all %+v)", r, refs)
		}
	}
	if len(refs) != 1 || refs[0].Field != "user" || refs[0].Value != "7" {
		t.Fatalf("refs = %+v, want only user(userId: 7)", refs)
	}
	// Escaped spelling of a real literal still counts: the
	// unicode escape decodes before recognition.
	refs = ScanQuery(`{ node(id: "VXNlcjo0Mg\u003d\u003d") { id } }`)
	if len(refs) != 1 || !refs[0].IsGlobal || refs[0].Global.LocalID != "42" {
		t.Fatalf("escaped literal refs = %+v", refs)
	}
}

// Envelope keys are case-sensitive JSON: {"Query": ...} is not
// a GraphQL envelope and must not be scanned as one, and a
// duplicate "query" key keeps standard last-wins semantics.
func TestWave38EnvelopeKeysCaseSensitive(t *testing.T) {
	body := `{"Query":"{ node(id: \"` + wave38User42 + `\") { id } }","Variables":{"id":"` + wave38User42 + `"}}`
	if refs := ScanBody(body); len(refs) != 0 {
		t.Fatalf("case-variant envelope scanned: %+v", refs)
	}
	body = `{"query":"{ user(userId: 1) { id } }","query":"{ node(id: \"` + wave38User42 + `\") { id } }"}`
	refs := ScanBody(body)
	if len(refs) != 1 || refs[0].Field != "node" || !refs[0].IsGlobal {
		t.Fatalf("duplicate query key refs = %+v, want last-wins node", refs)
	}
}

// A batch with a non-object entry stays unguessed (pinned:
// the server would not execute it), while a non-string query
// in a single envelope must not hide harvestable variables.
func TestWave38MalformedBatchEntriesDoNotBlindScan(t *testing.T) {
	body := `[123, {"query":"{ node(id: \"` + wave38User42 + `\") { id } }"}]`
	if refs := ScanBody(body); len(refs) != 0 {
		t.Fatalf("mixed batch guessed at: %+v", refs)
	}
	body = `{"query":123,"variables":{"cursor":"` + wave38User42 + `"}}`
	refs := ScanBody(body)
	if len(refs) != 1 || !refs[0].IsGlobal || refs[0].Variable != "cursor" {
		t.Fatalf("non-string query refs = %+v", refs)
	}
	// Variables as a JSON string (some clients double-encode)
	// is not an object: no harvest, no crash.
	body = `{"query":"{ node(id: $id) { id } }","variables":"{\"id\":\"` + wave38User42 + `\"}"}`
	refs = ScanBody(body)
	for _, r := range refs {
		if r.IsGlobal {
			t.Fatalf("double-encoded variables harvested: %+v", refs)
		}
	}
}

// A shared/cyclic hand-built variables structure terminates
// with bounded output instead of exponential blowup.
func TestWave38SharedVariablesBounded(t *testing.T) {
	leaf := map[string]any{"id": wave38User42}
	cur := leaf
	for i := 0; i < 40; i++ {
		cur = map[string]any{"a": cur, "b": cur}
	}
	refs := CollectFromVariables(cur)
	if len(refs) > 100001 {
		t.Fatalf("shared structure produced %d refs, want bounded", len(refs))
	}
	cyclic := map[string]any{"id": wave38User42}
	cyclic["self"] = cyclic
	refs = CollectFromVariables(cyclic)
	if len(refs) == 0 || len(refs) > 100001 {
		t.Fatalf("cyclic refs = %d, want bounded non-empty", len(refs))
	}
}

// Lookalikes stay quiet and swaps stay flagged: padded or
// whitespace-bearing candidates never decode, a victim that is
// the same object under the other alphabet is no swap, and
// confusion types are deduplicated/sorted deterministically.
func TestWave38LookalikesAndSwapDeterminism(t *testing.T) {
	for _, cand := range []string{" " + wave38User42, wave38User42 + "\n", "VXNl cjo0Mg==", strings.Repeat("A", 100000)} {
		if _, ok := Decode(cand); ok {
			t.Fatalf("Decode(%q...) succeeded, want reject", cand[:min(20, len(cand))])
		}
	}
	// Same object, unpadded spelling: no same-type swap.
	if cands := GenerateSwaps(wave38User42, "VXNlcjo0Mg", nil); len(cands) != 0 {
		t.Fatalf("same-object victim produced swaps: %+v", cands)
	}
	first := GenerateSwaps(wave38User42, "43", []string{"Post", "Admin", "Post", "User", "bad type", ""})
	for i := 0; i < 30; i++ {
		got := GenerateSwaps(wave38User42, "43", []string{"Admin", "Post", "bad type", "User", "Post"})
		if len(got) != len(first) {
			t.Fatalf("swap count unstable: %+v vs %+v", got, first)
		}
		for j := range got {
			if got[j] != first[j] {
				t.Fatalf("swap order unstable at %d: %+v vs %+v", j, got, first)
			}
			if got[j].AutoConfirm {
				t.Fatalf("auto-confirmable candidate: %+v", got[j])
			}
		}
	}
	if len(first) != 3 || first[0].Kind != SwapSameType || !first[1].TypeConfusion || !first[2].TypeConfusion {
		t.Fatalf("swaps = %+v, want same-type then sorted confusion", first)
	}
}
