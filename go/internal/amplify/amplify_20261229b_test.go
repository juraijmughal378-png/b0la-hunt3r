package amplify

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Sensitive aliases behind a chain of nested fragment
// spreads still execute: fragment nesting adds no
// selection depth, so a server happily runs
// mutation { ...F0 } where F0 spreads F1 ... down to
// the aliases. Expansion stopped at depth 10, so
// eleven wrappers hid the whole alias pack.
func TestDeepFragmentChainAliases20261229b(t *testing.T) {
	chain := func(depth int, tail string) string {
		var sb strings.Builder
		for i := 0; i < depth; i++ {
			fmt.Fprintf(&sb, " fragment F%d on Mutation { ...F%d }", i, i+1)
		}
		fmt.Fprintf(&sb, " fragment F%d on Mutation { %s }", depth, tail)
		return sb.String()
	}
	aliases := "a1: verifyOtp a2: verifyOtp a3: verifyOtp"
	deep := "mutation { ...F0 }" + chain(15, aliases)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/graphql", 200, gqlBody(deep)),
	})
	if e := find(entries, VerdictSensitiveAlias); e == nil || !e.Loud ||
		e.MaxSensitiveRepeats != 3 {
		t.Fatalf("aliases behind 15 fragment spreads hid: %+v", entries)
	}

	// Controls: a shallow chain still counts, an unspread
	// deep chain and a skipped deep spread stay quiet,
	// and a cyclic chain terminates without inventing
	// executions.
	shallow := "mutation { ...F0 }" + chain(3, aliases)
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/graphql", 200, gqlBody(shallow)),
	})
	if e := find(entries, VerdictSensitiveAlias); e == nil ||
		e.MaxSensitiveRepeats != 3 {
		t.Fatalf("shallow fragment chain lost: %+v", entries)
	}
	for _, q := range []string{
		"mutation { user { id } }" + chain(15, aliases),
		"mutation { ...F0 @skip(if: true) }" + chain(15, aliases),
		"mutation { ...F0 } fragment F0 on Mutation { ...F1 }" +
			" fragment F1 on Mutation { ...F0 }",
	} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/graphql", 200, gqlBody(q)),
		}); len(entries) != 0 {
			t.Fatalf("inert fragment chain invented amplification: %q -> %+v", q, entries)
		}
	}
}
