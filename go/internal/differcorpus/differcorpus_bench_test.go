package differcorpus

import "testing"

// Benchmarks (2026-12-22): full-corpus Score cost — the
// calibration check run whenever a differ profile changes.

var benchSinkReport Report

func BenchmarkScoreCorpus(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkReport = ScoreCorpus()
	}
}

func BenchmarkScore(b *testing.B) {
	pairs := Corpus()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkReport = Score(pairs)
	}
}
