package mutation

import "testing"

// TestSwapIDsChangedFlagExact pins the changed flag
// against plus/encoded ID spellings: a hit whose
// replacement is byte-identical to the matched spelling
// is not a change, and the raw URL comes back untouched.
func TestSwapIDsChangedFlagExact(t *testing.T) {
	cases := []struct {
		raw, from, to, want string
		changed             bool
	}{
		// Fuzz corpus ef97d6611df061bf: space's query
		// spelling "+" in a path, literal "+" other ID.
		{"+", " ", "+", "+", false},
		{"https://lab.test/a+b", "a b", "a+b", "https://lab.test/a+b", false},
		// Same IDs, path spelling that really differs.
		{"https://lab.test/a%20b", "a b", "a+b", "https://lab.test/a+b", true},
		// Query: "+" is space, a literal plus escapes.
		{"https://lab.test/x?id=+", " ", "+", "https://lab.test/x?id=%2B", true},
		{"https://lab.test/x?id=%2B", "+", " ", "https://lab.test/x?id=+", true},
		// Encoded spelling already equals the escaped
		// replacement: no change in either component.
		{"https://lab.test/x?id=a+b", "a b", "a+b", "https://lab.test/x?id=a%2Bb", true},
		{"https://lab.test/a%2Fb", "a%2Fb", "a/b", "https://lab.test/a%2Fb", false},
		{"https://lab.test/%2F", "/", "%2F", "https://lab.test/%252F", true},
		// One identical component plus one real swap is
		// still a change.
		{"https://lab.test/+?id=+", " ", "+", "https://lab.test/+?id=%2B", true},
		// Backslash canonicalisation alone is not a swap:
		// the raw URL returns byte-identical.
		{`https:\\lab.test\+`, " ", "+", `https:\\lab.test\+`, false},
	}
	for _, c := range cases {
		got, changed := SwapIDs(c.raw, c.from, c.to)
		if got != c.want || changed != c.changed {
			t.Errorf("SwapIDs(%q, %q, %q) = %q, %v; want %q, %v",
				c.raw, c.from, c.to, got, changed, c.want, c.changed)
		}
		if changed == (got == c.raw) {
			t.Errorf("SwapIDs(%q, %q, %q): changed=%v but identical=%v",
				c.raw, c.from, c.to, changed, got == c.raw)
		}
	}
}
