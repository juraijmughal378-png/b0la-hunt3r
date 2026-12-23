package reportlint

import "testing"

// Wave 4C benchmark for the 2026-12-22 SARIF export, which
// shipped without one: a dirty 100-finding draft's issues
// rendered as SARIF JSON for CI.

var benchSARIFSink []byte

func BenchmarkMarshalSARIFJSON100Findings(b *testing.B) {
	doc := benchDocument(100)
	for i := range doc.Findings {
		switch i % 3 {
		case 0:
			doc.Findings[i].CanaryProof = false
			doc.Findings[i].EvidenceRefs = nil
		case 1:
			doc.Findings[i].FixRecommendation = "fix it"
			doc.Findings[i].Description = "TODO: write this up"
		}
	}
	res := Lint(doc)
	if len(res.Issues) == 0 {
		b.Fatal("expected issues in dirty draft")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := res.MarshalSARIFJSON()
		if err != nil {
			b.Fatal(err)
		}
		benchSARIFSink = raw
	}
}
