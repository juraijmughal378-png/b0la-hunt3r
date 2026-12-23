package mutation

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 4C benchmarks for the 2026-12-22 evening round-2
// operators, which shipped without any. Planning runs once
// per recorded exchange, so per-exchange cost is the unit.

func benchExchange() models.Exchange {
	return models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/orders/42?owner=42&view=full",
		RequestBody: `{"owner_id":42,"title":"alice order","amount":1299}`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/json", Present: true},
			{Name: "X-User-Id", Value: "42", Present: true},
		},
	}
}

var benchPlanSink []PlanEntry

func BenchmarkRound2OperatorPlan(b *testing.B) {
	ex := benchExchange()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchPlanSink = Round2OperatorPlan(ex, "42", "99")
	}
}

func BenchmarkIDSwapVariantPlan(b *testing.B) {
	ex := benchExchange()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchPlanSink = IDSwapVariantPlan(ex, "42", "99")
	}
}

func BenchmarkRound2Plan(b *testing.B) {
	ex := benchExchange()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchPlanSink = Round2Plan(ex)
	}
}
