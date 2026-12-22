package soft200

import (
	"fmt"
	"strings"
	"testing"
)

// benchOwnerBody is a realistic owner invoice document, a few
// KiB of nested JSON with rotating fields (request id,
// timestamp) that normalisation must mask.
func benchOwnerBody(requestID string) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(`{"id":1042,"owner":"alice","canary":"CANARY-7f3a","request_id":%q,"timestamp":"2026-12-22T10:00:00Z","invoice":{"number":"INV-1042","total":1299.50,"currency":"USD","items":[`, requestID))
	for i := 0; i < 40; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(fmt.Sprintf(`{"sku":"SKU-%03d","description":"line item %d","qty":%d,"price":%d.99}`, i, i, i%5+1, 10+i))
	}
	sb.WriteString(`]},"notes":"private billing notes for alice"}`)
	return sb.String()
}

var benchResultSink Result
var benchBatchSink BatchResult
var benchBoolSink bool

func BenchmarkJudgeSoft200Error(b *testing.B) {
	in := Input{
		Owner:  Response{Status: 200, Body: benchOwnerBody("req-owner-1")},
		Cross:  Response{Status: 200, Body: `{"success":false,"error":"forbidden","message":"you do not have access to this invoice"}`},
		Canary: "CANARY-7f3a",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchResultSink = JudgeEnforcement(in)
	}
}

func BenchmarkJudgeCanaryBypass(b *testing.B) {
	in := Input{
		Owner:  Response{Status: 200, Body: benchOwnerBody("req-owner-1")},
		Cross:  Response{Status: 200, Body: benchOwnerBody("req-cross-9")},
		Canary: "CANARY-7f3a",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchResultSink = JudgeEnforcement(in)
	}
}

func BenchmarkJudgeIdenticalBodyNoCanary(b *testing.B) {
	// No canary planted: proof must come from identical-body
	// comparison after masking rotating fields.
	owner := strings.Replace(benchOwnerBody("req-owner-1"), `"canary":"CANARY-7f3a",`, "", 1)
	cross := strings.Replace(benchOwnerBody("req-cross-9"), `"canary":"CANARY-7f3a",`, "", 1)
	in := Input{
		Owner: Response{Status: 200, Body: owner},
		Cross: Response{Status: 200, Body: cross},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchResultSink = JudgeEnforcement(in)
	}
}

func BenchmarkJudgeRefused403(b *testing.B) {
	in := Input{
		Owner:  Response{Status: 200, Body: benchOwnerBody("req-owner-1")},
		Cross:  Response{Status: 403, Body: `{"error":"forbidden"}`},
		Canary: "CANARY-7f3a",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchResultSink = JudgeEnforcement(in)
	}
}

func BenchmarkIsSoft200Error(b *testing.B) {
	r := Response{Status: 200, Body: `{"data":null,"errors":[{"message":"not authorised","extensions":{"code":"FORBIDDEN"}}]}`}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchBoolSink = IsSoft200Error(r)
	}
}

func BenchmarkJudgeBatch100Probes(b *testing.B) {
	probes := make([]BatchProbe, 100)
	for i := range probes {
		// Alternate orderings: foreign first (blocked) and
		// own first with foreign later (returned) — the
		// first-element-only pattern.
		if i%2 == 0 {
			probes[i] = BatchProbe{Label: fmt.Sprintf("foreign-first-%d", i), Status: 200, Elements: []BatchElement{
				{ID: "foreign-1", Foreign: true, Outcome: OutcomeError},
				{ID: "own-1", Foreign: false, Outcome: OutcomeReturned},
				{ID: "own-2", Foreign: false, Outcome: OutcomeReturned},
			}}
		} else {
			probes[i] = BatchProbe{Label: fmt.Sprintf("own-first-%d", i), Status: 200, Elements: []BatchElement{
				{ID: "own-1", Foreign: false, Outcome: OutcomeReturned},
				{ID: "foreign-1", Foreign: true, Outcome: OutcomeReturned},
				{ID: "own-2", Foreign: false, Outcome: OutcomeReturned},
			}}
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchBatchSink = JudgeBatch(probes)
	}
}
