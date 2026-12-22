package soft200corpus

import "testing"

// Benchmarks (2026-12-22): full-corpus Score cost — the
// calibration check run whenever soft-200 classification
// changes.

var benchSinkReport Report

func BenchmarkScore(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkReport = Score()
	}
}

func BenchmarkScoreCases(b *testing.B) {
	cases := Corpus()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkReport = ScoreCases(cases)
	}
}
