package gqlpaths

// Lane BT wave10 2026-12-30 second pass: CoverageOf
// normalised operator keys by overwriting in map
// iteration order, so conflicting spellings of one key
// (tested vs not) flipped Tested run to run; Summary
// printed a hand-built Kind raw, letting control
// characters forge lines. Failing-first, positive
// controls pin ordinary coverage/summary.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func TestLaneBT20261230CoverageConflictingKeysDeterministic(t *testing.T) {
	probes := Plan([]graphql.Entry{{Operation: "query",
		RootField: "invoice", Endpoint: "/graphql",
		Verdict: graphql.VerdictServed, IDVariables: []string{"id"}}})
	// An explicit not-tested spelling must never be
	// overwritten into tested by a normalised duplicate,
	// whatever the map order.
	for i := 0; i < 100; i++ {
		c := CoverageOf(probes, map[string]bool{
			"Query invoice /graphql":              false,
			"query invoice /graphql":              true,
			"query invoice /graphql?x=1":          true,
			"query invoice /graphql;jsessionid=s": true,
		})
		if c.Tested != 0 || len(c.Untested) != 1 {
			t.Fatalf("iteration %d: conflicting keys claimed tested: %+v", i, c)
		}
	}
	// Positive control: agreeing spellings still cover.
	c := CoverageOf(probes, map[string]bool{
		"Query invoice /graphql":     true,
		"query invoice /graphql?x=1": true,
	})
	if c.Tested != 1 || len(c.Untested) != 0 {
		t.Errorf("agreeing coverage control: %+v", c)
	}
}

func TestLaneBT20261230SummaryKindControls(t *testing.T) {
	s := Summary([]Probe{{Kind: "direct_field\nFAKE=9"}})
	if strings.Contains(s, "\n") || strings.Contains(s, "FAKE") {
		t.Errorf("summary forged by kind: %q", s)
	}
	// Positive control: ordinary kinds still summarise.
	s = Summary([]Probe{{Kind: KindDirect}, {Kind: KindNode}})
	if !strings.Contains(s, "direct_field=1") ||
		!strings.Contains(s, "node_refetch=1") {
		t.Errorf("summary control: %q", s)
	}
}
