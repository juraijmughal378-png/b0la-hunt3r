package packnegtest

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
)

// Benchmarks (2026-12-22): converting/generating negative
// tests from a batch of confirmed pack findings, the shape
// a full audit run hands over at report time.

var benchSinkResult Result
var benchSinkSuite negtest.Suite

func benchFindings(n int) []PackFinding {
	inputs := make([]PackFinding, 0, n)
	for i := 0; i < n; i++ {
		inputs = append(inputs, PackFinding{
			Title:      fmt.Sprintf("BOLA: bob accessed alice's object %d", i),
			Verdict:    "CONFIRMED",
			Reportable: true,
			Rule:       "canary_marker_match",
			Method:     "GET",
			URL:        fmt.Sprintf("https://lab.example.com/api/v1/orders/%d", 1000+i),
			Owner:      "alice",
			Attacker:   "bob",
		})
	}
	return inputs
}

func BenchmarkConvert100Findings(b *testing.B) {
	inputs := benchFindings(100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkResult = Convert(inputs)
	}
	if len(benchSinkResult.Findings) != 100 {
		b.Fatalf("findings = %d, want 100 (skipped %+v)",
			len(benchSinkResult.Findings), benchSinkResult.Skipped)
	}
}

func BenchmarkGenerate100Findings(b *testing.B) {
	inputs := benchFindings(100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		suite, res, err := Generate(inputs, negtest.Options{})
		if err != nil {
			b.Fatal(err)
		}
		benchSinkSuite, benchSinkResult = suite, res
	}
	if len(benchSinkSuite.Cases) != 100 {
		b.Fatalf("cases = %d, want 100", len(benchSinkSuite.Cases))
	}
}
