package gqlpaths

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func BenchmarkPlan1000(b *testing.B) {
	entries := make([]graphql.Entry, 1000)
	for i := range entries {
		entries[i] = graphql.Entry{
			Operation: "query", RootField: fmt.Sprintf("field%d", i),
			Endpoint: "/graphql", Verdict: graphql.VerdictServed,
			IDVariables: []string{"id"},
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := Plan(entries); len(got) != 1000 {
			b.Fatalf("probes=%d", len(got))
		}
	}
}
