package clientreport

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Wave 4C benchmarks for the 2026-12-22 evening client-report
// code (executive summary, taxonomy section, HTML
// accessibility), which shipped without any.

func benchPacks(n int) []proofcontract.Pack {
	severities := []string{"critical", "high", "medium", "low"}
	packs := make([]proofcontract.Pack, n)
	for i := range packs {
		packs[i] = fixturePack(
			fmt.Sprintf("BOLA: bob accessed alice's private object %d", i),
			severities[i%len(severities)], "API1:2023", "CWE-639",
			fmt.Sprintf("%064x", i+1))
	}
	return packs
}

var benchReportSink Report
var benchRenderSink string

func BenchmarkBuild100Packs(b *testing.B) {
	in := Input{Title: "Acme assessment", Client: "Acme",
		Date: "2026-12-22", Packs: benchPacks(100),
		Matrix: matrixRows()}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := Build(in)
		if err != nil {
			b.Fatal(err)
		}
		benchReportSink = r
	}
}

func BenchmarkMarkdown100Findings(b *testing.B) {
	r, err := Build(Input{Packs: benchPacks(100), Matrix: matrixRows()})
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(Markdown(r))))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchRenderSink = Markdown(r)
	}
}

func BenchmarkHTML100Findings(b *testing.B) {
	r, err := Build(Input{Packs: benchPacks(100), Matrix: matrixRows()})
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(HTML(r))))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchRenderSink = HTML(r)
	}
}

func BenchmarkRenderTaxonomySection100(b *testing.B) {
	r, err := Build(Input{Packs: benchPacks(100)})
	if err != nil {
		b.Fatal(err)
	}
	inputs := make([]TaxonomyFindingInput, len(r.Findings))
	for i, f := range r.Findings {
		inputs[i] = TaxonomyFindingInput{
			Finding: f,
			Descriptor: bolataxonomy.Descriptor{
				IdentifierLocation: "path",
			},
		}
	}
	if !strings.Contains(RenderTaxonomySection(inputs), "direct") &&
		RenderTaxonomySection(inputs) == "" {
		b.Fatal("empty taxonomy section")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchRenderSink = RenderTaxonomySection(inputs)
	}
}
